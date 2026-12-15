//! Scrubbing of deleted `app_events` rows once convergence rollback eligibility
//! has passed (SC-083) or immediately on local user deletion (mdk#4433).
//!
//! Within the convergence rollback horizon, inbound `kind: 5` deletes and
//! `kind: 4891` admin removals leave raw `app_events` intact so branch-switch
//! withdrawal (`invalidate_app_event_by_source`) can restore original
//! plaintext, tags, `imeta` attachment metadata, and media epoch secret
//! references cleanly.
//!
//! Once a delete/removal settles past the rollback horizon (or when the local
//! user publishes a delete), this module overwrites and clears:
//! - `app_events.plaintext` and `app_events.tags_json` (keeping only minimal
//!   structural thread-placement tags for thread messages, `'[]'` otherwise)
//!   and sets `content_scrubbed = 1` so relay replay cannot resurrect them;
//! - all `kind: 1009` edit rows targeting a deleted message (across `ReInit`
//!   hops, including invalidated edits) and any individually retracted
//!   `kind: 1009` edit or `kind: 7` reaction;
//! - materialized copies in `message_timeline` and `chat_list_rows`;
//! - `imported_media_file_keys`, `encrypted_media_epoch_secret_references`,
//!   `attachment_history`, `attachment_acquisition`, `media_files` (returning
//!   released `FileId`s for the host/app layer to unlink), and ownerless
//!   `outgoing_attachment_uploads`;
//! - unreferenced `retention_managed = 1` `encrypted_media_epoch_secrets` rows
//!   whose `source_epoch` is strictly older than the media-retirement horizon.
//!
//! Live (non-deleted) edited messages intentionally retain their original
//! `app_events.plaintext` and accepted `kind: 1009` edit versions to preserve
//! NIP-01 history-export/backup event-ID verification (`history_export_page`)
//! and the public `message_edit_history` contract.

use super::*;
use media_store::FileId;
use std::collections::{BTreeMap, BTreeSet};

/// Outcome of scrubbing settled or locally deleted `app_events` rows.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubDeletedAppEventsResult {
    /// Number of `app_events` rows scrubbed (deleted targets plus edits
    /// targeting deleted messages).
    pub scrubbed_events: usize,
    /// Number of unreferenced `encrypted_media_epoch_secrets` rows retired.
    pub pruned_media_epoch_secrets: usize,
    /// Encrypted media store files whose `media_files` catalog rows were
    /// removed by this scrub and can be unlinked on disk.
    #[serde(skip)]
    pub released_media_files: Vec<FileId>,
    /// True when logical scrubbing committed but WAL truncation remains
    /// pending behind an active reader/writer.
    pub erasure_pending: bool,
}

impl ScrubDeletedAppEventsResult {
    pub(crate) fn merge_from(&mut self, other: Self) {
        self.scrubbed_events = self.scrubbed_events.saturating_add(other.scrubbed_events);
        self.pruned_media_epoch_secrets = self
            .pruned_media_epoch_secrets
            .saturating_add(other.pruned_media_epoch_secrets);
        for file_id in other.released_media_files {
            if !self.released_media_files.contains(&file_id) {
                self.released_media_files.push(file_id);
            }
        }
        self.erasure_pending |= other.erasure_pending;
    }

    pub(crate) fn did_work(&self) -> bool {
        self.scrubbed_events > 0 || self.pruned_media_epoch_secrets > 0
    }
}

struct ScrubTarget {
    group_id_hex: String,
    message_id_hex: String,
    kind: u64,
    kept_tags_json: String,
}

struct SyntheticTimelineScrubTarget {
    group_id_hex: String,
    message_id_hex: String,
    sender: String,
    recorded_at: i64,
    received_at: i64,
    kept_tags_json: String,
}

struct ScrubPlan {
    head_hex: String,
    targets: Vec<ScrubTarget>,
    synthetic_timeline_targets: Vec<SyntheticTimelineScrubTarget>,
    retire_epochs_by_hop: BTreeMap<String, BTreeSet<i64>>,
}

impl ScrubPlan {
    fn is_empty(&self) -> bool {
        self.targets.is_empty()
            && self.synthetic_timeline_targets.is_empty()
            && self.retire_epochs_by_hop.values().all(BTreeSet::is_empty)
    }
}

/// Read-only fast-path check: returns `true` only when at least one unscrubbed
/// settled deleted target/edit exists or at least one unreferenced
/// `retention_managed = 1` epoch secret is eligible for retirement.
pub(crate) fn has_settled_scrub_work_tx(
    tx: &Connection,
    group_id_hex: &str,
    settled_before_epoch: Option<u64>,
    retire_media_before_epoch: Option<u64>,
) -> StorageResult<bool> {
    let plan = resolve_settled_scrub_plan_tx(
        tx,
        group_id_hex,
        settled_before_epoch,
        retire_media_before_epoch,
    )?;
    Ok(!plan.is_empty())
}

/// Read-only fast-path check for a single local delete/removal control.
pub(crate) fn has_control_scrub_work_tx(
    tx: &Connection,
    group_id_hex: &str,
    control_message_id_hex: &str,
    retire_media_before_epoch: Option<u64>,
) -> StorageResult<bool> {
    let plan = resolve_control_scrub_plan_tx(
        tx,
        group_id_hex,
        control_message_id_hex,
        retire_media_before_epoch,
    )?;
    Ok(!plan.is_empty())
}

/// Scrub all settled deleted targets (and their dependent edits) across
/// `group_id_hex`'s `ReInit` lineage chain. Caller must enable
/// `PRAGMA secure_delete = ON` before opening the `IMMEDIATE` transaction.
pub(crate) fn scrub_settled_deleted_app_events_tx(
    tx: &Connection,
    group_id_hex: &str,
    settled_before_epoch: Option<u64>,
    retire_media_before_epoch: Option<u64>,
) -> StorageResult<ScrubDeletedAppEventsResult> {
    debug_assert_eq!(
        tx.query_row_cached("PRAGMA secure_delete", [], |row| row.get::<_, i64>(0))
            .unwrap_or(0),
        1,
        "secure_delete must be ON before the scrub transaction is opened"
    );
    let plan = resolve_settled_scrub_plan_tx(
        tx,
        group_id_hex,
        settled_before_epoch,
        retire_media_before_epoch,
    )?;
    execute_scrub_plan_tx(tx, plan)
}

/// Scrub the authorized targets (and dependent edits) of one specific
/// `kind: 5` or `kind: 4891` control immediately (used when the local user
/// publishes a delete/removal). Caller must enable `PRAGMA secure_delete = ON`
/// before opening the `IMMEDIATE` transaction.
pub(crate) fn scrub_deleted_app_events_by_control_tx(
    tx: &Connection,
    group_id_hex: &str,
    control_message_id_hex: &str,
    retire_media_before_epoch: Option<u64>,
) -> StorageResult<ScrubDeletedAppEventsResult> {
    debug_assert_eq!(
        tx.query_row_cached("PRAGMA secure_delete", [], |row| row.get::<_, i64>(0))
            .unwrap_or(0),
        1,
        "secure_delete must be ON before the scrub transaction is opened"
    );
    let plan = resolve_control_scrub_plan_tx(
        tx,
        group_id_hex,
        control_message_id_hex,
        retire_media_before_epoch,
    )?;
    execute_scrub_plan_tx(tx, plan)
}

/// Returns whether a `kind: 1009` edit targets a message in the group's
/// lineage whose `app_events` row is already scrubbed (`content_scrubbed = 1`).
/// Checked before inserting the edit so late-arriving edit plaintext and tags
/// never reach disk or WAL.
pub(crate) fn edit_target_is_scrubbed_tx(
    tx: &Connection,
    group_id_hex: &str,
    tags: &[Vec<String>],
) -> StorageResult<bool> {
    let Some(target_id) = tag_value(tags, EVENT_REF_TAG) else {
        return Ok(false);
    };
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex)?;
    if chain.is_empty() {
        return Ok(false);
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut values: Vec<rusqlite::types::Value> = chain
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Text(target_id.to_owned()));
    tx.prepare_cached(&format!(
        "SELECT EXISTS(
            SELECT 1 FROM app_events
            WHERE {group_clause}
              AND message_id_hex = ?
              AND content_scrubbed != 0
              AND kind NOT IN (5, 7, 1009, 4891)
         )"
    ))
    .storage()?
    .query_row(params_from_iter(values.iter()), |row| row.get(0))
    .storage()
}

/// Minimal structural tags retained on a scrubbed deleted row so it keeps its
/// thread placement on timeline reads and rebuilds without retaining message
/// content, `imeta` attachment keys/nonces/locators, pubkeys, or custom tags.
fn scrubbed_structural_tags(kind: u64, tags: &[Vec<String>]) -> Vec<Vec<String>> {
    let mut kept = Vec::new();
    match kind {
        NIP22_COMMENT_KIND => {
            if let Some(root) = cgka_traits::thread_root_tag(tags) {
                kept.push(vec!["E".to_owned(), root.to_owned()]);
            }
            if let Some(parent) = cgka_traits::threads::thread_message_parent(kind, tags) {
                kept.push(vec!["e".to_owned(), parent.to_owned()]);
            }
            if let Some(k) = tags.iter().find_map(|tag| {
                (tag.first().map(String::as_str) == Some("k"))
                    .then(|| tag.get(1))
                    .flatten()
                    .filter(|val| val.parse::<u64>().is_ok())
            }) {
                kept.push(vec!["k".to_owned(), k.clone()]);
            }
        }
        MARMOT_APP_EVENT_KIND_CHAT | MARMOT_APP_EVENT_KIND_POLL => {
            if let Some(root) = cgka_traits::thread_root_tag(tags) {
                kept.push(vec!["E".to_owned(), root.to_owned()]);
            }
        }
        MARMOT_APP_EVENT_KIND_AGENT_ITEM => {
            let root = cgka_traits::thread_root_tag(tags);
            if let Some(root) = root {
                kept.push(vec!["E".to_owned(), root.to_owned()]);
            }
            if let Some(parent) = cgka_traits::agent_item_thread_parent(tags)
                && root != Some(parent)
            {
                kept.push(vec!["e".to_owned(), parent.to_owned()]);
            }
        }
        _ => {}
    }
    kept
}

fn hop_cutoff_i64(
    hop: &str,
    head_hex: &str,
    head_cutoff: Option<u64>,
) -> StorageResult<Option<i64>> {
    // Any stitched ReInit predecessor hop is terminal: no rollback or late
    // past-epoch message can arrive on it again.
    let cutoff = if hop != head_hex {
        Some(u64::MAX)
    } else {
        head_cutoff
    };
    Ok(match cutoff {
        None => None,
        Some(u64::MAX) => Some(i64::MAX),
        Some(value) => Some(u64_to_i64(value)?),
    })
}

fn resolve_settled_scrub_plan_tx(
    tx: &Connection,
    group_id_hex: &str,
    settled_before_epoch: Option<u64>,
    retire_media_before_epoch: Option<u64>,
) -> StorageResult<ScrubPlan> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex.as_ref())?;
    let head_hex = chain
        .last()
        .cloned()
        .unwrap_or_else(|| group_id_hex.into_owned());
    let mut controls = Vec::new();
    let chain_t_clause = crate::app::reinit_lineage::group_in_clause("t.group_id_hex", chain.len());
    let chain_em_clause =
        crate::app::reinit_lineage::group_in_clause("em.group_id_hex", chain.len());
    let chain_mt_clause =
        crate::app::reinit_lineage::group_in_clause("mt.group_id_hex", chain.len());
    let control_sql = format!(
        "SELECT c.group_id_hex, c.message_id_hex, c.source_message_id_hex, c.source_epoch,
                c.direction, c.sender, c.plaintext, c.kind, c.tags_json, c.recorded_at, c.received_at,
                c.invalidated, c.invalidation_reason, c.moderation_grant, c.insert_order
         FROM app_events AS c
         WHERE c.group_id_hex = ?
           AND c.kind IN (5, 4891)
           AND c.invalidated = 0
           AND c.source_epoch IS NOT NULL
           AND (
               c.source_epoch < ?
               OR (c.direction = 'sent' AND c.source_message_id_hex IS NOT NULL)
           )
           AND (c.kind = 5 OR c.moderation_grant != 0)
           AND EXISTS (
               SELECT 1
               FROM message_modifier_edges AS m
               WHERE m.group_id_hex = c.group_id_hex
                 AND m.modifier_message_id_hex = c.message_id_hex
                 AND (
                     EXISTS (
                         SELECT 1 FROM app_events AS t
                         WHERE {chain_t_clause}
                           AND t.message_id_hex = m.target_message_id_hex
                           AND t.content_scrubbed = 0
                           AND t.kind NOT IN (5, 4891, 1985, 4890, 1018, 1200, 1202)
                           AND (
                               (c.kind = 4891 AND t.kind = 9)
                               OR (
                                   c.kind = 5
                                   AND (
                                       t.sender = c.sender
                                       OR (c.moderation_grant != 0 AND t.kind NOT IN (7, 1009))
                                   )
                               )
                           )
                     )
                     OR EXISTS (
                         SELECT 1 FROM message_modifier_edges AS em
                         JOIN app_events AS e
                           ON e.group_id_hex = em.group_id_hex
                          AND e.message_id_hex = em.modifier_message_id_hex
                         WHERE {chain_em_clause}
                           AND em.target_message_id_hex = m.target_message_id_hex
                           AND em.kind = 1009
                           AND e.content_scrubbed = 0
                           AND (
                               c.moderation_grant != 0
                               OR e.sender = c.sender
                               OR EXISTS (
                                   SELECT 1 FROM app_events AS t
                                   WHERE {chain_t_clause}
                                     AND t.message_id_hex = m.target_message_id_hex
                                     AND t.sender = c.sender
                               )
                           )
                     )
                     OR (
                         c.kind = 5
                         AND EXISTS (
                             SELECT 1 FROM message_timeline AS mt
                             WHERE {chain_mt_clause}
                               AND mt.message_id_hex = m.target_message_id_hex
                               AND mt.kind = 1201
                               AND (mt.sender = c.sender OR c.moderation_grant != 0)
                               AND NOT EXISTS (
                                   SELECT 1 FROM app_events AS orig
                                   WHERE orig.group_id_hex = mt.group_id_hex
                                     AND orig.message_id_hex = mt.message_id_hex
                               )
                         )
                     )
                 )
           )"
    );
    for hop in &chain {
        // When `settled_before_epoch` is `None` (active group inside its
        // initial rollback window), use `0` so remote controls (`source_epoch
        // >= 0`) never satisfy `c.source_epoch < 0` while published local
        // deletes (`direction = 'sent' AND source_message_id_hex IS NOT NULL`)
        // still recover across restarts without waiting for epoch advance.
        let cutoff_i64 = hop_cutoff_i64(hop, &head_hex, settled_before_epoch)?.unwrap_or(0);
        let mut values: Vec<rusqlite::types::Value> = Vec::with_capacity(2 + chain.len() * 4);
        values.push(rusqlite::types::Value::Text(hop.clone()));
        values.push(rusqlite::types::Value::Integer(cutoff_i64));
        for _ in 0..4 {
            values.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
        }
        let mut stmt = tx.prepare_cached(&control_sql).storage()?;
        let hop_controls = stmt
            .query_map(params_from_iter(values.iter()), raw_event_from_row)
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        controls.extend(hop_controls);
    }

    let mut targets_by_key = BTreeMap::<(String, String), ScrubTarget>::new();
    let mut synthetic_by_key = BTreeMap::<(String, String), SyntheticTimelineScrubTarget>::new();
    let mut retire_epochs_by_hop = BTreeMap::<String, BTreeSet<i64>>::new();
    for control in &controls {
        collect_targets_for_control_tx(
            tx,
            &chain,
            &head_hex,
            control,
            retire_media_before_epoch,
            &mut targets_by_key,
            &mut synthetic_by_key,
            &mut retire_epochs_by_hop,
        )?;
    }

    // Also retire any retention-managed epoch secrets whose last reference was
    // already cleared earlier (e.g. an immediate local delete while the epoch
    // was still active) now that the epoch has passed the retirement horizon.
    for hop in &chain {
        let Some(media_cutoff_i64) = hop_cutoff_i64(hop, &head_hex, retire_media_before_epoch)?
        else {
            continue;
        };
        let mut stmt = tx
            .prepare_cached(
                "SELECT DISTINCT s.source_epoch
                 FROM encrypted_media_epoch_secrets AS s
                 WHERE s.group_id_hex = ?1
                   AND s.retention_managed = 1
                   AND s.source_epoch < ?2
                   AND NOT EXISTS (
                       SELECT 1 FROM encrypted_media_epoch_secret_references AS r
                       WHERE r.group_id_hex = s.group_id_hex
                         AND r.source_epoch = s.source_epoch
                   )",
            )
            .storage()?;
        let epochs = stmt
            .query_map(params![hop, media_cutoff_i64], |row| row.get::<_, i64>(0))
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        if !epochs.is_empty() {
            retire_epochs_by_hop
                .entry(hop.clone())
                .or_default()
                .extend(epochs);
        }
    }

    Ok(ScrubPlan {
        head_hex,
        targets: targets_by_key.into_values().collect(),
        synthetic_timeline_targets: synthetic_by_key.into_values().collect(),
        retire_epochs_by_hop,
    })
}

fn resolve_control_scrub_plan_tx(
    tx: &Connection,
    group_id_hex: &str,
    control_message_id_hex: &str,
    retire_media_before_epoch: Option<u64>,
) -> StorageResult<ScrubPlan> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(tx, group_id_hex.as_ref())?;
    let head_hex = chain
        .last()
        .cloned()
        .unwrap_or_else(|| group_id_hex.into_owned());
    let mut control = None;
    for hop in chain.iter().rev() {
        if let Some(event) = raw_app_event_tx(tx, hop, control_message_id_hex)? {
            control = Some(event);
            break;
        }
    }
    let Some(control) = control else {
        return Ok(ScrubPlan {
            head_hex,
            targets: Vec::new(),
            synthetic_timeline_targets: Vec::new(),
            retire_epochs_by_hop: BTreeMap::new(),
        });
    };
    if control.invalidated
        || !matches!(
            control.kind,
            MARMOT_APP_EVENT_KIND_DELETE | MARMOT_APP_EVENT_KIND_REMOVE
        )
    {
        return Ok(ScrubPlan {
            head_hex,
            targets: Vec::new(),
            synthetic_timeline_targets: Vec::new(),
            retire_epochs_by_hop: BTreeMap::new(),
        });
    }
    let mut targets_by_key = BTreeMap::<(String, String), ScrubTarget>::new();
    let mut synthetic_by_key = BTreeMap::<(String, String), SyntheticTimelineScrubTarget>::new();
    let mut retire_epochs_by_hop = BTreeMap::<String, BTreeSet<i64>>::new();
    collect_targets_for_control_tx(
        tx,
        &chain,
        &head_hex,
        &control,
        retire_media_before_epoch,
        &mut targets_by_key,
        &mut synthetic_by_key,
        &mut retire_epochs_by_hop,
    )?;
    Ok(ScrubPlan {
        head_hex,
        targets: targets_by_key.into_values().collect(),
        synthetic_timeline_targets: synthetic_by_key.into_values().collect(),
        retire_epochs_by_hop,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal collector threading lineage, horizon, and target maps"
)]
fn collect_targets_for_control_tx(
    tx: &Connection,
    chain: &[String],
    head_hex: &str,
    control: &RawAppEvent,
    retire_media_before_epoch: Option<u64>,
    targets_by_key: &mut BTreeMap<(String, String), ScrubTarget>,
    synthetic_by_key: &mut BTreeMap<(String, String), SyntheticTimelineScrubTarget>,
    retire_epochs_by_hop: &mut BTreeMap<String, BTreeSet<i64>>,
) -> StorageResult<()> {
    let target_ids: BTreeSet<String> = match control.kind {
        MARMOT_APP_EVENT_KIND_REMOVE => {
            if !control.moderation_grant {
                return Ok(());
            }
            removal_validation::targets(tx, head_hex, Some(&control.message_id_hex))?
                .remove(&control.message_id_hex)
                .unwrap_or_default()
        }
        MARMOT_APP_EVENT_KIND_DELETE => {
            let mut ids: BTreeSet<String> = tag_values(&control.tags, EVENT_REF_TAG)
                .map(ToOwned::to_owned)
                .collect();
            if ids.is_empty() {
                ids = modifier_edge_targets_tx(tx, &control.group_id_hex, &control.message_id_hex)?;
            }
            ids
        }
        _ => return Ok(()),
    };

    for target_id in &target_ids {
        let rows = chain_rows_for_message_tx(tx, chain, target_id)?;
        if rows.is_empty() {
            // Held agent-item case: no first event stored, only `kind: 1009`
            // edits targeting `target_id`, plus a synthetic `message_timeline`
            // row keyed by `target_id`.
            if control.kind == MARMOT_APP_EVENT_KIND_DELETE {
                for (edit_hop, edit_id) in
                    edit_events_targeting_message_in_chain_tx(tx, chain, target_id)?
                {
                    let Some((edit, scrubbed)) =
                        raw_app_event_with_scrubbed_tx(tx, &edit_hop, &edit_id)?
                    else {
                        continue;
                    };
                    if !scrubbed && (edit.sender == control.sender || control.moderation_grant) {
                        insert_scrub_target(
                            tx,
                            &edit,
                            "[]".to_owned(),
                            head_hex,
                            retire_media_before_epoch,
                            targets_by_key,
                            retire_epochs_by_hop,
                        )?;
                    }
                }
                collect_synthetic_held_agent_item_timeline_targets_tx(
                    tx,
                    chain,
                    target_id,
                    control,
                    synthetic_by_key,
                )?;
            }
            continue;
        }

        for (target, already_scrubbed) in rows {
            if !control_authorizes_target(control, &target) {
                continue;
            }
            if !already_scrubbed {
                let kept_tags = if matches!(
                    target.kind,
                    MARMOT_APP_EVENT_KIND_EDIT | MARMOT_APP_EVENT_KIND_REACTION
                ) {
                    Vec::new()
                } else {
                    scrubbed_structural_tags(target.kind, &target.tags)
                };
                insert_scrub_target(
                    tx,
                    &target,
                    tags_json(&kept_tags)?,
                    head_hex,
                    retire_media_before_epoch,
                    targets_by_key,
                    retire_epochs_by_hop,
                )?;
            }
            // Also scrub any unscrubbed `kind: 1009` edits targeting this
            // deleted message (including cross-hop ReInit edits and
            // invalidated/superseded edits, even if the target itself was
            // already scrubbed earlier).
            if !matches!(
                target.kind,
                MARMOT_APP_EVENT_KIND_EDIT | MARMOT_APP_EVENT_KIND_REACTION
            ) {
                for (edit_hop, edit_id) in
                    edit_events_targeting_message_in_chain_tx(tx, chain, target_id)?
                {
                    let Some((edit, edit_scrubbed)) =
                        raw_app_event_with_scrubbed_tx(tx, &edit_hop, &edit_id)?
                    else {
                        continue;
                    };
                    if !edit_scrubbed {
                        insert_scrub_target(
                            tx,
                            &edit,
                            "[]".to_owned(),
                            head_hex,
                            retire_media_before_epoch,
                            targets_by_key,
                            retire_epochs_by_hop,
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn control_authorizes_target(control: &RawAppEvent, target: &RawAppEvent) -> bool {
    match control.kind {
        MARMOT_APP_EVENT_KIND_REMOVE => {
            control.moderation_grant && target.kind == MARMOT_APP_EVENT_KIND_CHAT
        }
        MARMOT_APP_EVENT_KIND_DELETE => match target.kind {
            MARMOT_APP_EVENT_KIND_DELETE
            | MARMOT_APP_EVENT_KIND_REMOVE
            | MARMOT_APP_EVENT_KIND_REPORT
            | MARMOT_APP_EVENT_KIND_REVIEW
            | MARMOT_APP_EVENT_KIND_POLL_RESPONSE
            | MARMOT_APP_EVENT_KIND_AGENT_STREAM_START
            | MARMOT_APP_EVENT_KIND_AGENT_REQUEST => false,
            MARMOT_APP_EVENT_KIND_REACTION | MARMOT_APP_EVENT_KIND_EDIT => {
                target.sender == control.sender
            }
            _ => target.sender == control.sender || control.moderation_grant,
        },
        _ => false,
    }
}

fn insert_scrub_target(
    tx: &Connection,
    target: &RawAppEvent,
    kept_tags_json: String,
    head_hex: &str,
    retire_media_before_epoch: Option<u64>,
    targets_by_key: &mut BTreeMap<(String, String), ScrubTarget>,
    retire_epochs_by_hop: &mut BTreeMap<String, BTreeSet<i64>>,
) -> StorageResult<()> {
    let key = (target.group_id_hex.clone(), target.message_id_hex.clone());
    if targets_by_key.contains_key(&key) {
        return Ok(());
    }
    if let Some(media_cutoff_i64) =
        hop_cutoff_i64(&target.group_id_hex, head_hex, retire_media_before_epoch)?
    {
        let ref_epochs = encrypted_media_secret_reference_epochs_for_message_tx(
            tx,
            &target.group_id_hex,
            &target.message_id_hex,
        )?;
        for epoch in ref_epochs {
            if epoch < media_cutoff_i64 {
                retire_epochs_by_hop
                    .entry(target.group_id_hex.clone())
                    .or_default()
                    .insert(epoch);
            }
        }
    }
    targets_by_key.insert(
        key,
        ScrubTarget {
            group_id_hex: target.group_id_hex.clone(),
            message_id_hex: target.message_id_hex.clone(),
            kind: target.kind,
            kept_tags_json,
        },
    );
    Ok(())
}

fn chain_rows_for_message_tx(
    tx: &Connection,
    chain: &[String],
    message_id_hex: &str,
) -> StorageResult<Vec<(RawAppEvent, bool)>> {
    let mut rows = Vec::new();
    for hop in chain {
        if let Some(row) = raw_app_event_with_scrubbed_tx(tx, hop, message_id_hex)? {
            rows.push(row);
        }
    }
    Ok(rows)
}

fn raw_app_event_with_scrubbed_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<Option<(RawAppEvent, bool)>> {
    tx.query_row_cached(
        "SELECT group_id_hex, message_id_hex, source_message_id_hex, source_epoch,
                direction, sender, plaintext, kind, tags_json, recorded_at, received_at,
                invalidated, invalidation_reason, moderation_grant, insert_order, content_scrubbed
         FROM app_events
         WHERE group_id_hex = ?1 AND message_id_hex = ?2",
        params![group_id_hex, message_id_hex],
        |row| Ok((raw_event_from_row(row)?, row.get::<_, i64>(15)? != 0)),
    )
    .optional()
    .storage()
}

fn execute_scrub_plan_tx(
    tx: &Connection,
    plan: ScrubPlan,
) -> StorageResult<ScrubDeletedAppEventsResult> {
    if plan.is_empty() {
        return Ok(ScrubDeletedAppEventsResult::default());
    }
    let mut candidate_file_ids = Vec::<FileId>::new();
    let mut seen_candidate_files = BTreeSet::<[u8; 16]>::new();
    let mut scrubbed_events = 0usize;

    for target in &plan.targets {
        let group = target.group_id_hex.as_str();
        let msg = target.message_id_hex.as_str();

        // 1. Collect any media_files referenced by attachment_acquisition or
        //    outgoing_attachment_uploads for this message before detaching them.
        collect_candidate_media_files_tx(
            tx,
            group,
            msg,
            &mut candidate_file_ids,
            &mut seen_candidate_files,
        )?;

        // 2. Detach outgoing_attachment_upload_owners and delete any upload
        //    that now has zero owners (cascading bodies + releasing staged/ready
        //    media_files via `outgoing_upload_staged_released`).
        release_outgoing_uploads_for_message_tx(tx, group, msg)?;

        // 3. Zero and delete imported_media_file_keys.
        tx.execute_cached(
            "UPDATE imported_media_file_keys
             SET file_key = zeroblob(32)
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group, msg],
        )
        .storage()?;
        tx.execute_cached(
            "DELETE FROM imported_media_file_keys
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group, msg],
        )
        .storage()?;

        // 4. Release encrypted_media_epoch_secret_references for this message.
        tx.execute_cached(
            "DELETE FROM encrypted_media_epoch_secret_references
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group, msg],
        )
        .storage()?;

        // 5. Zero-overwrite and clear raw app_events plaintext + tags_json and
        //    mark `content_scrubbed = 1` so replays cannot resurrect content.
        tx.execute_cached(
            "UPDATE app_events
             SET plaintext = zeroblob(octet_length(plaintext)),
                 tags_json = zeroblob(octet_length(tags_json))
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group, msg],
        )
        .storage()?;
        let updated = tx
            .execute_cached(
                "UPDATE app_events
                 SET plaintext = '',
                     tags_json = ?3,
                     content_scrubbed = 1
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![group, msg, &target.kept_tags_json],
            )
            .storage()?;
        scrubbed_events = scrubbed_events.saturating_add(updated);

        // 6. Drop modifier edges for scrubbed edits/reactions and refresh
        //    reaction artwork sources.
        if matches!(
            target.kind,
            MARMOT_APP_EVENT_KIND_EDIT | MARMOT_APP_EVENT_KIND_REACTION
        ) {
            tx.execute_cached(
                "DELETE FROM message_modifier_edges
                 WHERE group_id_hex = ?1 AND modifier_message_id_hex = ?2",
                params![group, msg],
            )
            .storage()?;
            if target.kind == MARMOT_APP_EVENT_KIND_REACTION {
                crate::app::attachment_history::refresh_reaction_attachment_sources_tx(
                    tx,
                    group,
                    Some(msg),
                )?;
            }
        }

        // 7-9. Zero-overwrite and clear materialized copies in message_timeline,
        //      attachment_history/acquisition, and chat_list_rows.
        scrub_materialized_row_tx(
            tx,
            &plan.head_hex,
            group,
            msg,
            &target.kept_tags_json,
            false,
        )?;
    }

    for syn in &plan.synthetic_timeline_targets {
        let group = syn.group_id_hex.as_str();
        let msg = syn.message_id_hex.as_str();
        collect_candidate_media_files_tx(
            tx,
            group,
            msg,
            &mut candidate_file_ids,
            &mut seen_candidate_files,
        )?;
        release_outgoing_uploads_for_message_tx(tx, group, msg)?;
        // Persist a scrubbed `app_events` tombstone row for the missing original
        // agent item so full timeline rebuilds retain the deleted tombstone and
        // structural thread placement, and late-arriving edits or the missing
        // original cannot resurrect sensitive content.
        tx.execute_cached(
            "INSERT OR IGNORE INTO app_events (
                group_id_hex, message_id_hex, source_message_id_hex, source_epoch,
                direction, sender, plaintext, kind, tags_json,
                recorded_at, received_at, content_scrubbed
             )
             VALUES (?1, ?2, NULL, NULL, 'received', ?3, '', ?4, ?5, ?6, ?7, 1)",
            params![
                group,
                msg,
                &syn.sender,
                u64_to_i64(MARMOT_APP_EVENT_KIND_AGENT_ITEM)?,
                &syn.kept_tags_json,
                syn.recorded_at,
                syn.received_at,
            ],
        )
        .storage()?;
        let updated =
            scrub_materialized_row_tx(tx, &plan.head_hex, group, msg, &syn.kept_tags_json, true)?;
        scrubbed_events = scrubbed_events.saturating_add(updated);
    }

    // 10. Retire unreferenced retention-managed epoch secrets past the horizon.
    let mut pruned_media_epoch_secrets = 0usize;
    for (hop, epochs) in &plan.retire_epochs_by_hop {
        pruned_media_epoch_secrets = pruned_media_epoch_secrets.saturating_add(
            retire_unreferenced_encrypted_media_secret_epochs_tx(tx, hop, epochs)?,
        );
    }

    // 11. Report only candidate media files whose catalog row was actually removed.
    let mut released_media_files = Vec::new();
    for file_id in candidate_file_ids {
        let still_present: bool = tx
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM media_files WHERE id = ?1)",
                params![file_id.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .storage()?;
        if !still_present {
            released_media_files.push(file_id);
        }
    }

    Ok(ScrubDeletedAppEventsResult {
        scrubbed_events,
        pruned_media_epoch_secrets,
        released_media_files,
        erasure_pending: false,
    })
}

fn collect_synthetic_held_agent_item_timeline_targets_tx(
    tx: &Connection,
    chain: &[String],
    target_id: &str,
    control: &RawAppEvent,
    synthetic_by_key: &mut BTreeMap<(String, String), SyntheticTimelineScrubTarget>,
) -> StorageResult<()> {
    for hop in chain {
        let key = (hop.clone(), target_id.to_owned());
        if synthetic_by_key.contains_key(&key) {
            continue;
        }
        let row = tx
            .query_row_cached(
                "SELECT sender, tags_json, timeline_at, received_at
                 FROM message_timeline
                 WHERE group_id_hex = ?1
                   AND message_id_hex = ?2
                   AND kind = ?3",
                params![
                    hop,
                    target_id,
                    u64_to_i64(MARMOT_APP_EVENT_KIND_AGENT_ITEM)?
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .storage()?;
        let Some((sender, raw_tags_json, timeline_at, received_at)) = row else {
            continue;
        };
        if sender != control.sender && !control.moderation_grant {
            continue;
        }
        let parsed_tags: Vec<Vec<String>> =
            serde_json::from_str(&raw_tags_json).unwrap_or_default();
        let kept_tags = scrubbed_structural_tags(MARMOT_APP_EVENT_KIND_AGENT_ITEM, &parsed_tags);
        let kept_tags_json = tags_json(&kept_tags)?;
        // Caller only invokes this when `app_events` holds no row for
        // `target_id` in the lineage; always persist a scrubbed tombstone row
        // and clear the synthetic projection so rebuilds and late arrivals stay
        // consistent even if `message_timeline` had no extra sensitive tags.
        synthetic_by_key.insert(
            key,
            SyntheticTimelineScrubTarget {
                group_id_hex: hop.clone(),
                message_id_hex: target_id.to_owned(),
                sender,
                recorded_at: timeline_at,
                received_at,
                kept_tags_json,
            },
        );
    }
    Ok(())
}

fn scrub_materialized_row_tx(
    tx: &Connection,
    head_hex: &str,
    group: &str,
    msg: &str,
    kept_tags_json: &str,
    mark_deleted: bool,
) -> StorageResult<usize> {
    tx.execute_cached(
        "UPDATE message_timeline
         SET plaintext = zeroblob(octet_length(plaintext)),
             tags_json = zeroblob(octet_length(tags_json)),
             media_json = CASE
                 WHEN media_json IS NULL THEN NULL
                 ELSE zeroblob(octet_length(media_json))
             END,
             reactions_json = zeroblob(octet_length(reactions_json)),
             edit_json = CASE
                 WHEN edit_json IS NULL THEN NULL
                 ELSE zeroblob(octet_length(edit_json))
             END
         WHERE group_id_hex = ?1 AND message_id_hex = ?2",
        params![group, msg],
    )
    .storage()?;
    let updated = if mark_deleted {
        tx.execute_cached(
            "UPDATE message_timeline
             SET deleted = 1,
                 plaintext = '',
                 tags_json = ?3,
                 media_json = NULL,
                 reactions_json = '{\"by_emoji\":{},\"user_reactions\":[]}',
                 edit_json = NULL
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group, msg, kept_tags_json],
        )
        .storage()?
    } else {
        tx.execute_cached(
            "UPDATE message_timeline
             SET plaintext = '',
                 tags_json = ?3,
                 media_json = NULL,
                 reactions_json = '{\"by_emoji\":{},\"user_reactions\":[]}',
                 edit_json = NULL
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![group, msg, kept_tags_json],
        )
        .storage()?
    };

    tx.execute_cached(
        "DELETE FROM attachment_history
         WHERE group_id_hex = ?1 AND message_id_hex = ?2",
        params![group, msg],
    )
    .storage()?;
    tx.execute_cached(
        "DELETE FROM attachment_acquisition
         WHERE group_id_hex = ?1 AND message_id_hex = ?2",
        params![group, msg],
    )
    .storage()?;

    tx.execute_cached(
        "UPDATE chat_list_rows
         SET last_message_preview = CASE
                 WHEN last_message_preview IS NULL THEN NULL
                 ELSE zeroblob(octet_length(last_message_preview))
             END,
             last_message_tags_json = CASE
                 WHEN last_message_tags_json IS NULL THEN NULL
                 ELSE zeroblob(octet_length(last_message_tags_json))
             END,
             last_message_media_json = CASE
                 WHEN last_message_media_json IS NULL THEN NULL
                 ELSE zeroblob(octet_length(last_message_media_json))
             END
         WHERE group_id_hex = ?1
           AND last_message_id_hex = ?2
           AND (?3 != 0 OR last_message_deleted != 0)",
        params![head_hex, msg, i64::from(mark_deleted)],
    )
    .storage()?;
    tx.execute_cached(
        "UPDATE chat_list_rows
         SET last_message_preview = '',
             last_message_tags_json = ?3,
             last_message_media_json = NULL,
             last_message_deleted = CASE WHEN ?4 != 0 THEN 1 ELSE last_message_deleted END
         WHERE group_id_hex = ?1
           AND last_message_id_hex = ?2
           AND (?4 != 0 OR last_message_deleted != 0)",
        params![head_hex, msg, kept_tags_json, i64::from(mark_deleted)],
    )
    .storage()?;
    Ok(updated)
}

fn collect_candidate_media_files_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
    out: &mut Vec<FileId>,
    seen: &mut BTreeSet<[u8; 16]>,
) -> StorageResult<()> {
    for sql in [
        "SELECT DISTINCT mr.file_id
         FROM attachment_acquisition AS q
         JOIN media_file_refs AS mr ON mr.token = q.token
         WHERE q.group_id_hex = ?1 AND q.message_id_hex = ?2",
        "SELECT DISTINCT u.file_id
         FROM outgoing_attachment_upload_owners AS o
         JOIN outgoing_attachment_uploads AS u ON u.token = o.token
         WHERE o.group_id_hex = ?1 AND o.message_id_hex = ?2 AND u.file_id IS NOT NULL",
    ] {
        let mut stmt = tx.prepare_cached(sql).storage()?;
        let rows = stmt
            .query_map(params![group_id_hex, message_id_hex], |row| {
                row.get::<_, Vec<u8>>(0)
            })
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        for bytes in rows {
            if let Some(file_id) = FileId::from_slice(&bytes)
                && seen.insert(*file_id.as_bytes())
            {
                out.push(file_id);
            }
        }
    }
    Ok(())
}

fn release_outgoing_uploads_for_message_tx(
    tx: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<()> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT token FROM outgoing_attachment_upload_owners
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
        )
        .storage()?;
    let tokens = stmt
        .query_map(params![group_id_hex, message_id_hex], |row| {
            row.get::<_, Vec<u8>>(0)
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    if tokens.is_empty() {
        return Ok(());
    }
    tx.execute_cached(
        "DELETE FROM outgoing_attachment_upload_owners
         WHERE group_id_hex = ?1 AND message_id_hex = ?2",
        params![group_id_hex, message_id_hex],
    )
    .storage()?;
    for token in tokens {
        let still_owned: bool = tx
            .query_row_cached(
                "SELECT EXISTS(
                    SELECT 1 FROM outgoing_attachment_upload_owners WHERE token = ?1
                 )",
                params![&token],
                |row| row.get(0),
            )
            .storage()?;
        if still_owned {
            continue;
        }
        tx.execute_cached(
            "UPDATE outgoing_attachment_uploads
             SET bytes = zeroblob(length(bytes)),
                 slot_json = NULL
             WHERE token = ?1",
            params![&token],
        )
        .storage()?;
        tx.execute_cached(
            "DELETE FROM outgoing_attachment_uploads WHERE token = ?1",
            params![&token],
        )
        .storage()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SqliteAccountStorage, SqliteStorageOptions};
    use cgka_traits::app_components::{
        ENCRYPTED_MEDIA_FORMAT_V2, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
    };
    use cgka_traits::app_event::AppMessageAuthority;
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    const GROUP: &str = "aa";
    const ALICE: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const BOB: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const ADMIN: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    fn event(
        id: &str,
        kind: u64,
        sender: &str,
        epoch: u64,
        at: u64,
        plaintext: &str,
        tags: Vec<Vec<String>>,
    ) -> StoredAppEvent {
        StoredAppEvent {
            group_id_hex: GROUP.to_owned(),
            message_id_hex: id.to_owned(),
            source_message_id_hex: Some(format!("src-{id}")),
            source_epoch: Some(epoch),
            direction: "received".to_owned(),
            sender: sender.to_owned(),
            plaintext: plaintext.to_owned(),
            kind,
            tags,
            recorded_at: at,
            received_at: at,
            origin_commit_id: None,
            moderation_grant: false,
        }
    }

    fn imeta_tag(url: &str, filename: &str, sha: &str, nonce: &str) -> Vec<String> {
        vec![
            "imeta".to_owned(),
            format!("url {url}"),
            "m image/png".to_owned(),
            format!("filename {filename}"),
            format!("x {sha}"),
            format!("n {nonce}"),
            format!("v {ENCRYPTED_MEDIA_FORMAT_V2}"),
        ]
    }

    fn seed_group(store: &SqliteAccountStorage, group_hex: &str) {
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT OR IGNORE INTO account_groups(group_id_hex, endpoint, updated_at)
                 VALUES (?1, '', 1)",
                params![group_hex],
            )
            .unwrap();
    }

    fn raw_plaintext_and_tags(
        store: &SqliteAccountStorage,
        group_hex: &str,
        id: &str,
    ) -> (String, String, i64) {
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT plaintext, tags_json, content_scrubbed
                 FROM app_events
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![group_hex, id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
    }

    fn timeline_plaintext_and_tags(
        store: &SqliteAccountStorage,
        group_hex: &str,
        id: &str,
    ) -> (String, String, Option<String>, bool) {
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT plaintext, tags_json, media_json, deleted
                 FROM message_timeline
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![group_hex, id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get::<_, i64>(3)? != 0,
                    ))
                },
            )
            .unwrap()
    }

    /// Within the rollback horizon, deleting a message preserves raw `app_events`
    /// and media references so convergence withdrawal restores everything cleanly
    /// (SC-083). Once past the rollback horizon, scrubbing wipes raw SQLite
    /// columns, WAL bytes, edits, media keys, and unreferenced epoch secrets, and
    /// blocks relay-replay or late-edit resurrection.
    #[test]
    fn settled_delete_respects_rollback_horizon_then_scrubs_db_wal_edits_media_and_blocks_replay() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("scrub-forensics.sqlite");
        let store = SqliteAccountStorage::from_connection_with_options(
            rusqlite::Connection::open(&db_path).unwrap(),
            SqliteStorageOptions::default(),
        )
        .unwrap();
        seed_group(&store, GROUP);
        let app = store.app_storage();

        let secret_body = "SUPER_SECRET_DELETED_BODY_4433";
        let secret_edit = "SUPER_SECRET_EDITED_BODY_4433";
        let secret_url = "https://blossom.example/secret-media-locator-4433";
        let secret_file = "classified-budget-4433.png";
        let sha = "ab".repeat(32);

        app.remember_encrypted_media_epoch_secret(
            GROUP,
            GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
            2,
            &[0x42; 32],
        )
        .unwrap();

        let msg = event(
            "m1",
            MARMOT_APP_EVENT_KIND_CHAT,
            ALICE,
            2,
            100,
            secret_body,
            vec![imeta_tag(secret_url, secret_file, &sha, "deadbeef01")],
        );
        app.record_app_event(&msg).unwrap();

        let edit = event(
            "e1",
            MARMOT_APP_EVENT_KIND_EDIT,
            ALICE,
            2,
            105,
            secret_edit,
            vec![vec!["e".to_owned(), "m1".to_owned()]],
        );
        app.record_app_event(&edit).unwrap();

        // Seed an imported_media_file_keys row and a file-backed outgoing upload owned by m1.
        let file_id = FileId([0x77; 16]);
        let upload_token = [0x88u8; 16];
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO imported_media_file_keys(group_id_hex, message_id_hex, ciphertext_sha256, file_key)
                 VALUES (?1, 'm1', ?2, ?3)",
                params![GROUP, &sha, &[0x99u8; 32][..]],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO media_files(id, file_key, state, category, byte_len, plaintext_digest, created_at, last_used_at)
                 VALUES (?1, ?2, 3, 1, 128, ?3, 100, 100)",
                params![file_id.as_bytes().as_slice(), &[0x55u8; 32][..], &[0x66u8; 32][..]],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO outgoing_attachment_uploads(
                    token, group_id_hex, source_epoch, plaintext_digest, bytes, slot_json, expires_at, file_id
                 ) VALUES (?1, ?2, 2, ?3, x'', '{}', 999999, ?4)",
                params![
                    upload_token.as_slice(),
                    GROUP,
                    &[0x66u8; 32][..],
                    file_id.as_bytes().as_slice()
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO outgoing_attachment_upload_owners(token, group_id_hex, message_id_hex)
                 VALUES (?1, ?2, 'm1')",
                params![upload_token.as_slice(), GROUP],
            )
            .unwrap();
        }

        // Alice deletes m1 in epoch 3.
        let delete = event(
            "d1",
            MARMOT_APP_EVENT_KIND_DELETE,
            ALICE,
            3,
            110,
            "",
            vec![vec!["e".to_owned(), "m1".to_owned()]],
        );
        app.record_app_event(&delete).unwrap();

        // Within rollback horizon (current_epoch = 8, max_rewind = 5 -> threshold = 3; 3 < 3 is false):
        let within = app
            .scrub_settled_deleted_app_events(GROUP, Some(3), Some(3))
            .unwrap();
        assert_eq!(within.scrubbed_events, 0);
        assert_eq!(within.pruned_media_epoch_secrets, 0);
        assert_eq!(raw_plaintext_and_tags(&store, GROUP, "m1").0, secret_body);
        assert_eq!(raw_plaintext_and_tags(&store, GROUP, "e1").0, secret_edit);

        // Withdrawal inside rollback horizon still restores full plaintext and tags.
        app.invalidate_app_event_by_source("src-d1", "branch_selection_withdrawn")
            .unwrap();
        let restored = app.timeline_message(GROUP, "m1").unwrap().unwrap();
        assert!(!restored.deleted);
        assert_eq!(restored.plaintext, secret_edit);
        assert!(restored.media.is_some());

        // Re-delete m1 with a fresh control d2 at epoch 3, then advance past rollback horizon
        // (current_epoch = 9, max_rewind = 5 -> settled_before_epoch = 4; 3 < 4 is true).
        let delete2 = event(
            "d2",
            MARMOT_APP_EVENT_KIND_DELETE,
            ALICE,
            3,
            115,
            "",
            vec![vec!["e".to_owned(), "m1".to_owned()]],
        );
        app.record_app_event(&delete2).unwrap();

        // Toggle caller's secure_delete OFF right before scrub to verify the
        // scrub enables PRAGMA secure_delete = ON before the IMMEDIATE tx and
        // restores the caller's original setting afterwards.
        store
            .lock()
            .unwrap()
            .execute_batch("PRAGMA secure_delete = OFF;")
            .unwrap();
        let scrubbed = app
            .scrub_settled_deleted_app_events(GROUP, Some(4), Some(4))
            .unwrap();
        let restored_pragma: i64 = store
            .lock()
            .unwrap()
            .query_row("PRAGMA secure_delete", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            restored_pragma, 0,
            "scrub must restore caller's original secure_delete pragma"
        );
        assert_eq!(scrubbed.scrubbed_events, 2, "must scrub both m1 and e1");
        assert_eq!(scrubbed.pruned_media_epoch_secrets, 1);
        assert_eq!(scrubbed.released_media_files, vec![file_id]);
        assert!(!scrubbed.erasure_pending);

        // Forensic SQLite table checks.
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, "m1"),
            (String::new(), "[]".to_owned(), 1)
        );
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, "e1"),
            (String::new(), "[]".to_owned(), 1)
        );
        assert_eq!(
            timeline_plaintext_and_tags(&store, GROUP, "m1"),
            (String::new(), "[]".to_owned(), None, true)
        );
        assert!(
            app.encrypted_media_epoch_secret(GROUP, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, 2)
                .unwrap()
                .is_none()
        );
        {
            let conn = store.lock().unwrap();
            for (table, sql) in [
                (
                    "imported_media_file_keys",
                    "SELECT count(*) FROM imported_media_file_keys",
                ),
                (
                    "encrypted_media_epoch_secret_references",
                    "SELECT count(*) FROM encrypted_media_epoch_secret_references",
                ),
                (
                    "outgoing_attachment_upload_owners",
                    "SELECT count(*) FROM outgoing_attachment_upload_owners",
                ),
                (
                    "outgoing_attachment_uploads",
                    "SELECT count(*) FROM outgoing_attachment_uploads",
                ),
                ("media_files", "SELECT count(*) FROM media_files"),
            ] {
                let n: i64 = conn.query_row(sql, [], |r| r.get(0)).unwrap();
                assert_eq!(n, 0, "{table} must have zero rows after scrub");
            }
        }

        // Relay replay of m1 cannot resurrect plaintext, tags, or media secret references.
        app.record_app_event(&msg).unwrap();
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, "m1"),
            (String::new(), "[]".to_owned(), 1)
        );
        let ref_count: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM encrypted_media_epoch_secret_references",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ref_count, 0, "replay must not resurrect media secret refs");

        // Late-arriving edit targeting the already-scrubbed m1 is inserted scrubbed directly.
        let late_edit_body = "LATE_EDIT_MUST_NOT_LINGER";
        let late_edit = event(
            "e-late",
            MARMOT_APP_EVENT_KIND_EDIT,
            ALICE,
            4,
            120,
            late_edit_body,
            vec![vec!["e".to_owned(), "m1".to_owned()]],
        );
        app.record_app_event(&late_edit).unwrap();
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, "e-late"),
            (String::new(), "[]".to_owned(), 1)
        );

        // Repeat settled scrub is a fast no-op.
        let repeat = app
            .scrub_settled_deleted_app_events(GROUP, Some(10), Some(10))
            .unwrap();
        assert_eq!(repeat.scrubbed_events, 0);
        assert_eq!(repeat.pruned_media_epoch_secrets, 0);

        // Close every handle before reading raw DB/WAL/SHM files (POSIX lock safety).
        drop(app);
        drop(store);
        for path in [
            db_path.clone(),
            db_path.with_extension("sqlite-wal"),
            db_path.with_extension("sqlite-shm"),
        ] {
            if !path.exists() {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            for needle in [
                secret_body,
                secret_edit,
                secret_url,
                secret_file,
                late_edit_body,
            ] {
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                    "{} still contained `{needle}` after scrub",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn unauthorized_delete_and_removal_never_scrub_while_authorized_admin_removal_does() {
        let store = SqliteAccountStorage::in_memory_for_test().unwrap();
        seed_group(&store, GROUP);
        let app = store.app_storage();

        let m_chat = "aa".repeat(32);
        let m_poll = "bb".repeat(32);
        let remove_body = r#"{"v":1,"action":"remove"}"#;

        app.record_app_event(&event(
            &m_chat,
            MARMOT_APP_EVENT_KIND_CHAT,
            ALICE,
            1,
            100,
            "alice chat secret",
            Vec::new(),
        ))
        .unwrap();
        app.record_app_event(&event(
            &m_poll,
            MARMOT_APP_EVENT_KIND_POLL,
            ALICE,
            1,
            101,
            "alice poll",
            Vec::new(),
        ))
        .unwrap();

        // Bob tries an unauthorized kind:5 delete against Alice's chat.
        app.record_app_event(&event(
            "d-unauth",
            MARMOT_APP_EVENT_KIND_DELETE,
            BOB,
            2,
            110,
            "",
            vec![vec!["e".to_owned(), m_chat.clone()]],
        ))
        .unwrap();
        // Bob tries an unauthorized kind:4891 removal (moderation_grant = false).
        app.record_app_event_with_source(
            &event(
                "r-unauth",
                MARMOT_APP_EVENT_KIND_REMOVE,
                BOB,
                2,
                111,
                remove_body,
                vec![vec!["e".to_owned(), m_chat.clone()]],
            ),
            None,
            Some(AppMessageAuthority {
                source_context: [1u8; 32],
                moderation_grant: false,
            }),
        )
        .unwrap();
        // Admin sends kind:4891 targeting a non-chat poll (4891 is chat-only).
        app.record_app_event_with_source(
            &event(
                "r-poll",
                MARMOT_APP_EVENT_KIND_REMOVE,
                ADMIN,
                2,
                112,
                remove_body,
                vec![vec!["e".to_owned(), m_poll.clone()]],
            ),
            None,
            Some(AppMessageAuthority {
                source_context: [2u8; 32],
                moderation_grant: true,
            }),
        )
        .unwrap();

        let noop = app
            .scrub_settled_deleted_app_events(GROUP, Some(10), Some(10))
            .unwrap();
        assert_eq!(noop.scrubbed_events, 0);
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, &m_chat).0,
            "alice chat secret"
        );
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, &m_poll).0,
            "alice poll"
        );

        // Authorized admin kind:4891 removal targeting m_chat scrubs once settled.
        app.record_app_event_with_source(
            &event(
                "r-auth",
                MARMOT_APP_EVENT_KIND_REMOVE,
                ADMIN,
                3,
                120,
                remove_body,
                vec![vec!["e".to_owned(), m_chat.clone()]],
            ),
            None,
            Some(AppMessageAuthority {
                source_context: [3u8; 32],
                moderation_grant: true,
            }),
        )
        .unwrap();
        let scrubbed = app
            .scrub_settled_deleted_app_events(GROUP, Some(10), Some(10))
            .unwrap();
        assert_eq!(scrubbed.scrubbed_events, 1);
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, &m_chat),
            (String::new(), "[]".to_owned(), 1)
        );
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, &m_poll).0,
            "alice poll"
        );
    }

    #[test]
    fn retracted_edit_and_reaction_scrub_while_live_edited_message_keeps_history_and_export() {
        let store = SqliteAccountStorage::in_memory_for_test().unwrap();
        seed_group(&store, GROUP);
        let app = store.app_storage();

        // Build a valid NIP-01 MarmotAppEvent so history_export_page verifies its event ID.
        let orig_ev = cgka_traits::MarmotAppEvent::new(
            ALICE.to_owned(),
            100,
            MARMOT_APP_EVENT_KIND_CHAT,
            Vec::new(),
            "original live text".to_owned(),
        );
        app.record_app_event(&event(
            &orig_ev.id,
            MARMOT_APP_EVENT_KIND_CHAT,
            ALICE,
            1,
            100,
            "original live text",
            Vec::new(),
        ))
        .unwrap();

        let edit_kept = cgka_traits::MarmotAppEvent::new(
            ALICE.to_owned(),
            105,
            MARMOT_APP_EVENT_KIND_EDIT,
            vec![vec!["e".to_owned(), orig_ev.id.clone()]],
            "kept edit v1".to_owned(),
        );
        app.record_app_event(&event(
            &edit_kept.id,
            MARMOT_APP_EVENT_KIND_EDIT,
            ALICE,
            1,
            105,
            "kept edit v1",
            vec![vec!["e".to_owned(), orig_ev.id.clone()]],
        ))
        .unwrap();

        let edit_retracted = event(
            "edit-retracted",
            MARMOT_APP_EVENT_KIND_EDIT,
            ALICE,
            1,
            106,
            "retracted sensitive edit",
            vec![vec!["e".to_owned(), orig_ev.id.clone()]],
        );
        app.record_app_event(&edit_retracted).unwrap();

        let react_retracted = event(
            "react-retracted",
            MARMOT_APP_EVENT_KIND_REACTION,
            ALICE,
            1,
            107,
            ":secret:",
            vec![
                vec!["e".to_owned(), orig_ev.id.clone()],
                imeta_tag(
                    "https://blossom.example/custom-emoji",
                    "secret-emoji.png",
                    &"cd".repeat(32),
                    "00112233",
                ),
            ],
        );
        app.record_app_event(&react_retracted).unwrap();

        // Author retracts edit-retracted and react-retracted only.
        app.record_app_event(&event(
            "d-modifiers",
            MARMOT_APP_EVENT_KIND_DELETE,
            ALICE,
            2,
            110,
            "",
            vec![
                vec!["e".to_owned(), "edit-retracted".to_owned()],
                vec!["e".to_owned(), "react-retracted".to_owned()],
            ],
        ))
        .unwrap();

        let scrubbed = app
            .scrub_settled_deleted_app_events(GROUP, Some(10), Some(10))
            .unwrap();
        assert_eq!(scrubbed.scrubbed_events, 2);
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, "edit-retracted"),
            (String::new(), "[]".to_owned(), 1)
        );
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, "react-retracted"),
            (String::new(), "[]".to_owned(), 1)
        );

        // Live target + kept edit remain intact for both edit history and NIP-01 export.
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, &orig_ev.id).0,
            "original live text"
        );
        let history = app
            .message_edit_history(GROUP, &orig_ev.id, None, 10)
            .unwrap();
        assert_eq!(history.versions.len(), 1);
        assert_eq!(history.versions[0].plaintext, "kept edit v1");

        let exported = app.history_export_page(GROUP, None, 20, 200).unwrap();
        let exported_ids: Vec<&str> = exported
            .iter()
            .filter_map(|row| row.event.as_ref().map(|e| e.event.id.as_str()))
            .collect();
        assert!(exported_ids.contains(&orig_ev.id.as_str()));
        assert!(exported_ids.contains(&edit_kept.id.as_str()));
        assert!(!exported_ids.contains(&"edit-retracted"));
        assert!(!exported_ids.contains(&"react-retracted"));
    }

    #[test]
    fn scrubbed_deleted_thread_comment_strips_imeta_and_keeps_thread_placement() {
        let store = SqliteAccountStorage::in_memory_for_test().unwrap();
        seed_group(&store, GROUP);
        let app = store.app_storage();

        app.record_app_event(&event(
            "root-msg",
            MARMOT_APP_EVENT_KIND_CHAT,
            ALICE,
            1,
            100,
            "thread root",
            Vec::new(),
        ))
        .unwrap();
        app.record_app_event(&event(
            "comment-1",
            NIP22_COMMENT_KIND,
            ALICE,
            1,
            105,
            "secret thread comment",
            vec![
                vec!["E".to_owned(), "root-msg".to_owned()],
                vec!["K".to_owned(), "9".to_owned()],
                vec!["P".to_owned(), BOB.to_owned()],
                vec!["e".to_owned(), "root-msg".to_owned()],
                vec!["k".to_owned(), "9".to_owned()],
                vec!["p".to_owned(), BOB.to_owned()],
                imeta_tag(
                    "https://blossom.example/thread-secret",
                    "thread.png",
                    &"ef".repeat(32),
                    "99887766",
                ),
            ],
        ))
        .unwrap();
        app.record_app_event(&event(
            "d-comment",
            MARMOT_APP_EVENT_KIND_DELETE,
            ALICE,
            2,
            110,
            "",
            vec![vec!["e".to_owned(), "comment-1".to_owned()]],
        ))
        .unwrap();

        let scrubbed = app
            .scrub_settled_deleted_app_events(GROUP, Some(10), Some(10))
            .unwrap();
        assert_eq!(scrubbed.scrubbed_events, 1);

        let (pt, tags, flag) = raw_plaintext_and_tags(&store, GROUP, "comment-1");
        assert!(pt.is_empty());
        assert_eq!(flag, 1);
        assert!(!tags.contains("imeta"));
        assert!(!tags.contains(BOB));
        assert!(!tags.contains("thread.png"));

        // Even after a full timeline rebuild, the deleted comment stays placed in its thread.
        app.rebuild_message_timeline_for_group(GROUP).unwrap();
        let row = app.timeline_message(GROUP, "comment-1").unwrap().unwrap();
        assert!(row.deleted);
        assert!(row.plaintext.is_empty());
        assert!(row.tags.is_empty(), "deleted reads still mask all tags");
        let thread = row.thread.expect("deleted comment must stay in thread");
        assert_eq!(thread.root_message_id_hex, "root-msg");
        assert_eq!(thread.parent_message_id_hex, "root-msg");
    }

    #[test]
    fn immediate_local_delete_scrubs_content_now_and_retires_active_epoch_secret_once_settled() {
        let store = SqliteAccountStorage::in_memory_for_test().unwrap();
        seed_group(&store, GROUP);
        let app = store.app_storage();

        app.remember_encrypted_media_epoch_secret(
            GROUP,
            GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
            2,
            &[0x33; 32],
        )
        .unwrap();
        let mut msg = event(
            "local-m1",
            MARMOT_APP_EVENT_KIND_CHAT,
            ALICE,
            2,
            100,
            "my local secret",
            vec![imeta_tag(
                "https://blossom.example/local",
                "local.png",
                &"44".repeat(32),
                "12345678",
            )],
        );
        msg.direction = "sent".to_owned();
        app.record_app_event(&msg).unwrap();

        let mut del = event(
            "local-d1",
            MARMOT_APP_EVENT_KIND_DELETE,
            ALICE,
            2,
            105,
            "",
            vec![vec!["e".to_owned(), "local-m1".to_owned()]],
        );
        del.direction = "sent".to_owned();
        app.record_app_event(&del).unwrap();

        // Immediate local scrub while still in epoch 2 (retire_media_before_epoch = None):
        // scrubs plaintext/tags/refs immediately without deleting active epoch 2's secret.
        let immediate = app
            .scrub_deleted_app_events_by_control(GROUP, "local-d1", None)
            .unwrap();
        assert_eq!(immediate.scrubbed_events, 1);
        assert_eq!(immediate.pruned_media_epoch_secrets, 0);
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, "local-m1"),
            (String::new(), "[]".to_owned(), 1)
        );
        assert!(
            app.encrypted_media_epoch_secret(GROUP, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, 2)
                .unwrap()
                .is_some(),
            "active epoch secret must stay available until the epoch leaves the active window"
        );

        // Once the group advances past the horizon, settled scrub retires the now-unreferenced
        // retention-managed epoch 2 secret automatically.
        let settled = app
            .scrub_settled_deleted_app_events(GROUP, Some(4), Some(4))
            .unwrap();
        assert_eq!(settled.scrubbed_events, 0);
        assert_eq!(settled.pruned_media_epoch_secrets, 1);
        assert!(
            app.encrypted_media_epoch_secret(GROUP, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, 2)
                .unwrap()
                .is_none()
        );

        // Even with `settled_before_epoch = None` (quiet group inside rollback
        // horizon), `scrub_settled_deleted_app_events` recovers a published
        // local delete (`direction = 'sent'`, `source_message_id_hex IS NOT
        // NULL`) while keeping a remote delete at the same epoch unscrubbed
        // (SC-083) and keeping an active-epoch media secret intact.
        app.remember_encrypted_media_epoch_secret(
            GROUP,
            GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
            3,
            &[0x88; 32],
        )
        .unwrap();
        let mut local_m2 = event(
            "local-m2",
            MARMOT_APP_EVENT_KIND_CHAT,
            ALICE,
            3,
            200,
            "local secret surviving crash before immediate scrub",
            vec![imeta_tag(
                "https://blossom.example/local2",
                "local2.png",
                &"55".repeat(32),
                "87654321",
            )],
        );
        local_m2.direction = "sent".to_owned();
        app.record_app_event(&local_m2).unwrap();
        let mut local_d2 = event(
            "local-d2",
            MARMOT_APP_EVENT_KIND_DELETE,
            ALICE,
            3,
            205,
            "",
            vec![vec!["e".to_owned(), "local-m2".to_owned()]],
        );
        local_d2.direction = "sent".to_owned();
        app.record_app_event(&local_d2).unwrap();

        let peer_m = event(
            "peer-m3",
            MARMOT_APP_EVENT_KIND_CHAT,
            BOB,
            3,
            210,
            "peer secret inside rollback horizon",
            Vec::new(),
        );
        app.record_app_event(&peer_m).unwrap();
        let peer_d = event(
            "peer-d3",
            MARMOT_APP_EVENT_KIND_DELETE,
            BOB,
            3,
            215,
            "",
            vec![vec!["e".to_owned(), "peer-m3".to_owned()]],
        );
        app.record_app_event(&peer_d).unwrap();

        let recovered = app
            .scrub_settled_deleted_app_events(GROUP, None, None)
            .unwrap();
        assert_eq!(recovered.scrubbed_events, 1);
        assert_eq!(recovered.pruned_media_epoch_secrets, 0);
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, "local-m2"),
            (String::new(), "[]".to_owned(), 1)
        );
        assert_eq!(
            raw_plaintext_and_tags(&store, GROUP, "peer-m3"),
            (
                "peer secret inside rollback horizon".to_owned(),
                "[]".to_owned(),
                0
            )
        );
        assert!(
            app.encrypted_media_epoch_secret(GROUP, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, 3)
                .unwrap()
                .is_some(),
            "active epoch 3 media secret must not retire when retire_media_before_epoch is None"
        );
    }

    #[test]
    fn reinit_cross_hop_delete_scrubs_predecessor_target_and_edits() {
        let store = SqliteAccountStorage::in_memory_for_test().unwrap();
        let g1 = GroupId::new(vec![0x91; 16]);
        let g2 = GroupId::new(vec![0x92; 16]);
        let g1_hex = hex::encode(g1.as_slice());
        let g2_hex = hex::encode(g2.as_slice());
        seed_group(&store, &g1_hex);
        seed_group(&store, &g2_hex);
        store
            .lock()
            .unwrap()
            .execute_batch(&format!(
                "INSERT INTO cgka_groups(id, epoch, record) VALUES (x'{g1_hex}', 4, x'00'), (x'{g2_hex}', 1, x'00');"
            ))
            .unwrap();
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g1,
                successor_group_id: g2,
                old_group_epoch: EpochId(4),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(100),
            })
            .unwrap();
        store.stitch_all_pending_reinit_continuity(110).unwrap();

        let app = store.app_storage();
        let mut g1_msg = event(
            "g1-m1",
            MARMOT_APP_EVENT_KIND_CHAT,
            ALICE,
            3,
            100,
            "g1 predecessor secret",
            Vec::new(),
        );
        g1_msg.group_id_hex = g1_hex.clone();
        app.record_app_event(&g1_msg).unwrap();

        let mut g2_edit = event(
            "g2-e1",
            MARMOT_APP_EVENT_KIND_EDIT,
            ALICE,
            1,
            120,
            "g2 successor edit secret",
            vec![vec!["e".to_owned(), "g1-m1".to_owned()]],
        );
        g2_edit.group_id_hex = g2_hex.clone();
        app.record_app_event(&g2_edit).unwrap();

        // Delete recorded on predecessor hop g1 (terminal once stitched!).
        let mut g1_del = event(
            "g1-d1",
            MARMOT_APP_EVENT_KIND_DELETE,
            ALICE,
            4,
            105,
            "",
            vec![vec!["e".to_owned(), "g1-m1".to_owned()]],
        );
        g1_del.group_id_hex = g1_hex.clone();
        app.record_app_event(&g1_del).unwrap();

        // Even while head g2 is at epoch 1 (head cutoff = None), terminal predecessor hop g1
        // is already settled, so g1-m1 and its cross-hop edit g2-e1 scrub immediately.
        let scrubbed = app
            .scrub_settled_deleted_app_events(&g2_hex, None, None)
            .unwrap();
        assert_eq!(scrubbed.scrubbed_events, 2);
        assert_eq!(
            raw_plaintext_and_tags(&store, &g1_hex, "g1-m1"),
            (String::new(), "[]".to_owned(), 1)
        );
        assert_eq!(
            raw_plaintext_and_tags(&store, &g2_hex, "g2-e1"),
            (String::new(), "[]".to_owned(), 1)
        );
    }
}
