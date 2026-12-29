//! Individual in-group reports and admin dismissal labels. No shared review workflow.
use super::*;
#[cfg(test)]
use crate::SqliteAccountStorage;
use crate::SqliteAppStorage;
use cgka_traits::app_event::AppMessageAuthority;
use cgka_traits::reporting::{ReportReason, parse_dismissal, parse_report};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentReport {
    pub report_id_hex: String,
    pub message_id_hex: String,
    pub message_author: String,
    pub reporter: String,
    pub reason: ReportReason,
    pub explanation: String,
    pub reported_at: u64,
    /// At least one authenticated admin labeled this specific report dismissed.
    pub dismissed: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentReportPage {
    pub reports: Vec<ContentReport>,
    pub next_cursor: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportDismissal {
    pub event_id_hex: String,
    pub admin: String,
    pub explanation: String,
    pub created_at: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportDismissalPage {
    pub labels: Vec<ReportDismissal>,
    pub next_cursor: Option<String>,
}

// One row per event. References can arrive before their targets. If the target
// is available, a mismatched author cannot mark that message as reported.
pub(super) fn refresh(conn: &Connection, group: &str, target: &str) -> StorageResult<()> {
    let group = canonical_group_id_hex(group);
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, group.as_ref())?;
    refresh_in_chain(conn, &chain, target)
}

/// Reconcile `content_reports` for every chat message in `chain` during a full
/// timeline rebuild without paying per-message queries for unreported rows.
///
/// Only targets that already hold a `content_reports` row or have a `kind = 1984`
/// modifier edge in `chain` can change; every other chat message is a proven
/// no-op (mdk#4517).
pub(super) fn refresh_chain(
    conn: &Connection,
    chain: &[String],
    chat_ids: &HashSet<String>,
) -> StorageResult<()> {
    if chain.is_empty() || chat_ids.is_empty() {
        return Ok(());
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let mut query_params: Vec<rusqlite::types::Value> =
        Vec::with_capacity(chain.len().saturating_mul(2) + 1);
    for hop in chain {
        query_params.push(rusqlite::types::Value::Text(hop.clone()));
    }
    for hop in chain {
        query_params.push(rusqlite::types::Value::Text(hop.clone()));
    }
    query_params.push(rusqlite::types::Value::Integer(u64_to_i64(
        MARMOT_APP_EVENT_KIND_REPORT,
    )?));
    let dirty_targets: Vec<String> = conn
        .prepare_cached(&format!(
            "SELECT DISTINCT message_id_hex
             FROM content_reports
             WHERE {group_clause}
             UNION
             SELECT DISTINCT target_message_id_hex
             FROM message_modifier_edges
             WHERE {group_clause} AND kind = ?"
        ))
        .storage()?
        .query_map(params_from_iter(query_params), |row| {
            row.get::<_, String>(0)
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    for target in dirty_targets {
        if chat_ids.contains(target.as_str()) {
            refresh_in_chain(conn, chain, &target)?;
        }
    }
    Ok(())
}

fn refresh_in_chain(conn: &Connection, chain: &[String], target: &str) -> StorageResult<()> {
    let original = raw_app_event_chain_tx(conn, chain, target)?;
    let group_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    conn.prepare_cached(&format!(
        "DELETE FROM content_reports WHERE {group_clause} AND message_id_hex=?"
    ))
    .storage()?
    .execute(chain_params(chain, params![target]))
    .storage()?;

    for report in
        app_events_targeting_message_chain_tx(conn, chain, MARMOT_APP_EVENT_KIND_REPORT, target)?
    {
        let Some(reference) = parse_report(&report.tags, &report.plaintext) else {
            continue;
        };
        if reference.target != target
            || original
                .as_ref()
                .is_some_and(|e| e.sender != reference.author)
        {
            continue;
        }
        conn.execute_cached(
            "INSERT INTO content_reports(group_id_hex,report_id_hex,message_id_hex,message_author,reporter,reason,reported_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![report.group_id_hex, report.message_id_hex, target, reference.author, report.sender,
                reference.reason.as_str(), u64_to_i64(report.recorded_at)?]).storage()?;
    }
    Ok(())
}

const HYDRATE_SINGLE_GROUP_REPORTS_SQL: &str = "SELECT j.value ->> 0,
            EXISTS (
                SELECT 1 FROM content_reports c
                WHERE c.group_id_hex = ?1
                  AND c.message_id_hex = j.value ->> 1
                  AND c.message_author = j.value ->> 2
            )
     FROM json_each(?2) AS j";

const HYDRATE_MULTI_GROUP_REPORTS_SQL: &str = "SELECT j.value ->> 0,
            EXISTS (
                SELECT 1 FROM content_reports c
                WHERE c.group_id_hex IN rarray(?1)
                  AND c.message_id_hex = j.value ->> 1
                  AND c.message_author = j.value ->> 2
            )
     FROM json_each(?2) AS j";

pub(super) fn hydrate(
    conn: &Connection,
    messages: &mut [TimelineMessageRecord],
) -> StorageResult<()> {
    if messages.is_empty() {
        return Ok(());
    }
    let mut chains = HashMap::<String, Vec<String>>::new();
    let mut all_hops = BTreeSet::<String>::new();
    for m in messages.iter() {
        let canonical = canonical_group_id_hex(&m.group_id_hex).into_owned();
        if let std::collections::hash_map::Entry::Vacant(entry) = chains.entry(canonical) {
            let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, entry.key())?;
            all_hops.extend(chain.iter().cloned());
            entry.insert(chain);
        }
    }
    // Fast path: an O(log N) index seek on `content_reports_target` skips per-row
    // hydration completely for chats that hold no reports at all.
    let reported_hops: HashSet<String> = if all_hops.len() == 1 {
        let only_hop = all_hops.into_iter().next().expect("single hop");
        let has_any: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM content_reports WHERE group_id_hex = ?1)",
                params![&only_hop],
                |row| row.get(0),
            )
            .storage()?;
        if !has_any {
            for message in messages.iter_mut() {
                message.has_reports = false;
            }
            return Ok(());
        }
        HashSet::from([only_hop])
    } else {
        let mut stmt = conn
            .prepare_cached(
                "SELECT g.value
                 FROM rarray(?1) AS g
                 WHERE EXISTS (SELECT 1 FROM content_reports c WHERE c.group_id_hex = g.value)",
            )
            .storage()?;
        let found = stmt
            .query_map(
                [crate::text_array(all_hops.iter().map(String::as_str))],
                |r| r.get::<_, String>(0),
            )
            .storage()?
            .collect::<Result<HashSet<_>, _>>()
            .storage()?;
        if found.is_empty() {
            for message in messages.iter_mut() {
                message.has_reports = false;
            }
            return Ok(());
        }
        found
    };

    // Group rows that touch at least one reported hop by their active hop set so
    // both single-hop and multi-hop lineages reuse one cached statement regardless
    // of page size and never fall back to per-message N+1 probes.
    let mut active_by_hops = BTreeMap::<Vec<String>, Vec<(usize, String, String)>>::new();
    for (index, message) in messages.iter_mut().enumerate() {
        let canonical = canonical_group_id_hex(&message.group_id_hex);
        let active_hops: Vec<String> = chains
            .get(canonical.as_ref())
            .into_iter()
            .flatten()
            .filter(|hop| reported_hops.contains(hop.as_str()))
            .cloned()
            .collect();
        if active_hops.is_empty() {
            message.has_reports = false;
            continue;
        }
        active_by_hops.entry(active_hops).or_default().push((
            index,
            message.message_id_hex.clone(),
            message.sender.clone(),
        ));
    }

    for (hops, entries) in active_by_hops {
        let targets_json = serde_json::to_string(&entries)
            .map_err(|error| StorageError::Serialization(error.to_string()))?;
        let mut statement = conn
            .prepare_cached(if hops.len() == 1 {
                HYDRATE_SINGLE_GROUP_REPORTS_SQL
            } else {
                HYDRATE_MULTI_GROUP_REPORTS_SQL
            })
            .storage()?;
        let rows = if hops.len() == 1 {
            statement
                .query_map(params![&hops[0], &targets_json], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?))
                })
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?
        } else {
            statement
                .query_map(
                    params![
                        crate::text_array(hops.iter().map(String::as_str)),
                        &targets_json
                    ],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?)),
                )
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?
        };
        for (index, has_reports) in rows {
            messages[index as usize].has_reports = has_reports;
        }
    }
    Ok(())
}

fn dismissal_page(
    conn: &Connection,
    group: &str,
    report: &str,
    after: Option<&str>,
    limit: usize,
) -> StorageResult<ReportDismissalPage> {
    let group = canonical_group_id_hex(group);
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, group.as_ref())?;
    let mut labels = Vec::new();
    // Query in bounded batches before parsing: unrelated NIP-32 labels may
    // reference the same report, and do not consume the returned page limit.
    let mut cursor = after.map(str::to_owned);
    loop {
        let group_clause =
            crate::app::reinit_lineage::group_in_clause("x.group_id_hex", chain.len());
        let mut statement = conn
            .prepare_cached(&format!(
                "SELECT e.message_id_hex,e.sender,e.plaintext,e.recorded_at,e.tags_json
                 FROM message_modifier_edges x JOIN app_events e
                   ON e.group_id_hex=x.group_id_hex AND e.message_id_hex=x.modifier_message_id_hex
                 WHERE {group_clause} AND x.target_message_id_hex=? AND x.kind=1985
                   AND e.invalidated=0 AND e.moderation_grant=1 AND e.authority_state=2
                   AND x.modifier_message_id_hex>COALESCE(?,'')
                 ORDER BY x.modifier_message_id_hex LIMIT 100"
            ))
            .storage()?;
        let rows = statement
            .query_map(chain_params(&chain, params![report, cursor]), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    app_event_tags(r, 4)?,
                ))
            })
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        if rows.is_empty() {
            break;
        }
        for (id, admin, explanation, created_at, tags) in rows {
            cursor = Some(id.clone());
            if parse_dismissal(&tags, &explanation)
                .is_some_and(|ids| ids.iter().any(|id| id == report))
            {
                labels.push(ReportDismissal {
                    event_id_hex: id,
                    admin,
                    explanation,
                    created_at: created_at as u64,
                });
                if labels.len() > limit {
                    labels.truncate(limit);
                    let next_cursor = labels.last().map(|label| label.event_id_hex.clone());
                    return Ok(ReportDismissalPage {
                        labels,
                        next_cursor,
                    });
                }
            }
        }
    }
    Ok(ReportDismissalPage {
        labels,
        next_cursor: None,
    })
}
impl SqliteAppStorage {
    /// Source authority is stored atomically with its dependent projections.
    pub fn record_app_event_with_source(
        &self,
        event: &StoredAppEvent,
        retention: Option<AppMessageRetentionDecision>,
        authority: Option<AppMessageAuthority>,
    ) -> StorageResult<TimelineProjectionUpdate> {
        self.record_app_event_inner(event, retention, Some(authority))
    }
    pub fn finalize_app_event_authority(
        &self,
        group: &str,
        id: &str,
        authority: Option<AppMessageAuthority>,
    ) -> StorageResult<Option<TimelineProjectionUpdate>> {
        let group = canonical_group_id_hex(group);
        let group = group.as_ref();
        let Some(authority) = authority else {
            return Ok(None);
        };
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let changed = conn
                .execute_cached(
                    "UPDATE app_events SET
                    authority_state = 2,
                    authority_context = ?3,
                    moderation_grant = CASE
                        WHEN kind = 5 AND authority_state = 0 THEN moderation_grant
                        WHEN kind IN (1985, 4891) THEN ?4
                        ELSE 0
                    END
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2 AND authority_state != 2",
                    params![
                        group,
                        id,
                        authority.source_context.as_slice(),
                        authority.moderation_grant,
                    ],
                )
                .storage()?;
            if changed == 0 {
                return Ok(None);
            }
            let Some((kind, tags)) = app_event_projection_parts_tx(&conn, group, id)? else {
                return Ok(None);
            };
            let ids = affected_timeline_message_ids_for_parts_tx(&conn, group, id, kind, &tags)?;
            for target in &ids {
                upsert_message_timeline_projection_for_message_tx(&conn, group, target)?;
            }
            let head_hex = crate::app::reinit_lineage::resolve_reinit_head_hex_tx(&conn, group)?;
            let messages = timeline_records_by_ids_tx(&conn, group, ids)?;
            let changes = messages
                .iter()
                .cloned()
                .map(|message| TimelineMessageChange::Upsert {
                    trigger: TimelineUpdateTrigger::SnapshotRefresh,
                    message: Box::new(message),
                })
                .collect();
            Ok(Some(TimelineProjectionUpdate {
                group_id_hex: head_hex,
                messages,
                changes,
            }))
        })
    }

    /// Individual reports in a group, optionally filtered to one app message.
    /// This shared content query deliberately bypasses personal timeline blocks.
    pub fn content_reports(
        &self,
        group: &str,
        message: Option<&str>,
        after: Option<&str>,
        limit: usize,
    ) -> StorageResult<ContentReportPage> {
        let group = canonical_group_id_hex(group);
        let group = group.as_ref();
        let conn = self.lock()?;
        let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(&conn, group)?;
        let limit = limit.clamp(1, 100);
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok(ContentReport {
                report_id_hex: r.get(0)?,
                message_id_hex: r.get(1)?,
                message_author: r.get(2)?,
                reporter: r.get(3)?,
                reason: ReportReason::parse(&r.get::<_, String>(4)?).unwrap_or(ReportReason::Other),
                explanation: r.get(5)?,
                reported_at: r.get::<_, i64>(6)? as u64,
                dismissed: false,
            })
        };
        let group_clause =
            crate::app::reinit_lineage::group_in_clause("r.group_id_hex", chain.len());
        // Choose an indexed target range for per-message queries; do not scan
        // every report in the group to find one message's page.
        let sql = format!("SELECT r.report_id_hex,r.message_id_hex,r.message_author,r.reporter,r.reason,e.plaintext,r.reported_at
             FROM content_reports r JOIN app_events e ON e.group_id_hex=r.group_id_hex AND e.message_id_hex=r.report_id_hex
             WHERE {group_clause} AND {}
               AND r.report_id_hex>COALESCE(?,'') AND e.invalidated=0
             ORDER BY r.report_id_hex LIMIT ?", if message.is_some() {"r.message_id_hex=?"} else {"? IS NULL"});
        let mut statement = conn.prepare_cached(&sql).storage()?;
        let mut reports = statement
            .query_map(
                chain_params(&chain, params![message, after, (limit + 1) as i64]),
                map_row,
            )
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        let next_cursor = if reports.len() > limit {
            reports.truncate(limit);
            reports.last().map(|r| r.report_id_hex.clone())
        } else {
            None
        };
        for report in &mut reports {
            report.dismissed = !dismissal_page(&conn, group, &report.report_id_hex, None, 1)?
                .labels
                .is_empty();
        }
        Ok(ContentReportPage {
            reports,
            next_cursor,
        })
    }
    pub fn report_dismissals(
        &self,
        group: &str,
        report: &str,
        after: Option<&str>,
        limit: usize,
    ) -> StorageResult<ReportDismissalPage> {
        let group = canonical_group_id_hex(group);
        let group = group.as_ref();
        let conn = self.lock()?;
        let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(&conn, group)?;
        if !raw_app_event_chain_tx(&conn, &chain, report)?
            .is_some_and(|e| e.kind == 1984 && !e.invalidated)
        {
            return Ok(ReportDismissalPage {
                labels: Vec::new(),
                next_cursor: None,
            });
        }
        dismissal_page(&conn, group, report, after, limit.clamp(1, 100))
    }
    /// The current projection for a reported message, including removal masking.
    /// Personal blocks do not prevent a member from inspecting reported content.
    pub fn reported_message(
        &self,
        group: &str,
        message: &str,
    ) -> StorageResult<Option<TimelineMessageRecord>> {
        let group = canonical_group_id_hex(group);
        let group = group.as_ref();
        let conn = self.lock()?;
        let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(&conn, group)?;
        let reported = chain_contains_message_tx(&conn, &chain, "content_reports", message)?;
        if !reported {
            return Ok(None);
        }
        Ok(
            timeline_records_by_ids_tx(&conn, group, BTreeSet::from([message.to_owned()]))?
                .into_iter()
                .next(),
        )
    }
    pub fn report_target_author(&self, group: &str, target: &str) -> StorageResult<Option<String>> {
        let group = canonical_group_id_hex(group);
        let conn = self.lock()?;
        let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(&conn, group.as_ref())?;
        Ok(raw_app_event_chain_tx(&conn, &chain, target)?
            .filter(|e| !e.invalidated)
            .map(|e| e.sender))
    }
    pub fn report_is_reviewable(&self, group: &str, id: &str) -> StorageResult<bool> {
        let group = canonical_group_id_hex(group);
        let conn = self.lock()?;
        let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(&conn, group.as_ref())?;
        Ok(raw_app_event_chain_tx(&conn, &chain, id)?
            .is_some_and(|e| e.kind == 1984 && !e.invalidated))
    }
}

// Retain only deletion evidence; reports and labels use ordinary message retention.
pub(super) fn retain_expired_target(
    conn: &Connection,
    group: &str,
    target: &str,
) -> StorageResult<()> {
    let group = canonical_group_id_hex(group);
    let group = group.as_ref();
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, group)?;
    let group_clause =
        crate::app::reinit_lineage::group_in_clause("edges.group_id_hex", chain.len());
    let mut retained: bool = conn
        .prepare_cached(&format!(
            "SELECT EXISTS(SELECT 1 FROM message_modifier_edges edges JOIN content_pruned_controls controls
              ON controls.group_id_hex=edges.group_id_hex AND controls.message_id_hex=edges.modifier_message_id_hex
              WHERE {group_clause} AND edges.target_message_id_hex=? AND edges.kind=5)"
        ))
        .storage()?
        .query_row(chain_params(&chain, params![target]), |row| row.get(0))
        .storage()?;
    if !retained {
        for control in removal_validation::targeting(conn, group, target)? {
            if control.moderation_grant && conn.query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM content_pruned_controls WHERE group_id_hex=?1 AND message_id_hex=?2)",
                params![&control.group_id_hex, control.message_id_hex], |row| row.get::<_,bool>(0),
            ).storage()? {
                retained=true;
                break;
            }
        }
    }
    if retained {
        conn.execute_cached(
            "INSERT OR IGNORE INTO content_expired_targets VALUES(?1,?2)",
            params![group, target],
        )
        .storage()?;
    }
    Ok(())
}

pub(super) fn target_expired(conn: &Connection, group: &str, id: &str) -> StorageResult<bool> {
    let group = canonical_group_id_hex(group);
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, group.as_ref())?;
    chain_contains_message_tx(conn, &chain, "content_expired_targets", id)
}

pub(super) fn rescrub_control(conn: &Connection, group: &str, id: &str) -> StorageResult<()> {
    let group = canonical_group_id_hex(group);
    let group = group.as_ref();
    let pruned: bool = conn
        .query_row_cached(
            "SELECT EXISTS (SELECT 1 FROM content_pruned_controls
         WHERE group_id_hex = ?1 AND message_id_hex = ?2)",
            params![group, id],
            |row| row.get(0),
        )
        .storage()?;
    if !pruned {
        return Ok(());
    }
    if let Some(event) = raw_app_event_tx(conn, group, id)? {
        let tags = control_tags(conn, &event)?
            .into_iter()
            .filter_map(|mut tag| {
                let limit = match (event.kind, tag.first().map(String::as_str)) {
                    (5 | 4891, Some("e")) => 2,
                    (5, Some("k")) => 2,
                    _ => return None,
                };
                tag.truncate(limit);
                Some(tag)
            })
            .collect::<Vec<_>>();
        conn.execute_cached(
            "UPDATE app_events SET tags_json=?3 WHERE group_id_hex=?1 AND message_id_hex=?2",
            params![
                group,
                id,
                serde_json::to_string(&tags).map_err(|e| StorageError::Backend(e.to_string()))?
            ],
        )
        .storage()?;
    }
    conn.execute_cached(
        "UPDATE app_events SET plaintext = zeroblob(octet_length(plaintext))
         WHERE group_id_hex = ?1 AND message_id_hex = ?2 AND (kind != 4891 OR NOT EXISTS (
           SELECT 1 FROM content_removal_validation v WHERE v.group_id_hex=?1 AND v.message_id_hex=?2 AND v.state=2
         ))",
        params![group, id],
    )
    .storage()?;
    conn.execute_cached(
        "UPDATE app_events SET
            plaintext = CASE WHEN kind = 4891 AND EXISTS (
              SELECT 1 FROM content_removal_validation v WHERE v.group_id_hex=?1 AND v.message_id_hex=?2 AND v.state=2
            ) THEN plaintext ELSE '' END,
            retention_seconds = NULL,
            retention_expires_at = NULL
         WHERE group_id_hex = ?1 AND message_id_hex = ?2 AND EXISTS (
            SELECT 1 FROM content_pruned_controls p
            WHERE p.group_id_hex = app_events.group_id_hex
              AND p.message_id_hex = app_events.message_id_hex
         )",
        params![group, id],
    )
    .storage()?;
    Ok(())
}
/// Removal retention uses original validation or a target-specific legacy hold;
/// reconstructed edges cannot establish the shape of the original decision.
fn control_tags(conn: &Connection, event: &RawAppEvent) -> StorageResult<Vec<Vec<String>>> {
    if event.kind == MARMOT_APP_EVENT_KIND_REMOVE {
        return removal_validation::retained_tags(conn, &event.group_id_hex, &event.message_id_hex);
    }
    if !app_event_tags_damaged_tx(conn, &event.group_id_hex, &event.message_id_hex)? {
        return Ok(event.tags.clone());
    }
    recovered_app_event_tags_tx(conn, &event.group_id_hex, &event.message_id_hex)
}
pub(super) fn retain_pruned_controls(
    conn: &Connection,
    group: &str,
    ids: &mut BTreeSet<String>,
) -> StorageResult<usize> {
    let group = canonical_group_id_hex(group);
    let group = group.as_ref();
    let mut retained = Vec::new();
    for id in ids.iter() {
        let Some(event) = raw_app_event_tx(conn, group, id)? else {
            continue;
        };
        if event.kind == 5 || (event.kind == 4891 && !control_tags(conn, &event)?.is_empty()) {
            conn.execute_cached(
                "INSERT OR IGNORE INTO content_pruned_controls VALUES(?1,?2)",
                params![group, id],
            )
            .storage()?;
            rescrub_control(conn, group, id)?;
            retained.push(id.clone());
        }
    }
    let count = retained.len();
    for id in retained {
        ids.remove(&id);
    }
    Ok(count)
}

impl SqliteAppStorage {
    /// Whether the content-report backfill has nothing left: its cursor has
    /// reached the prefix migration 0079 froze, which nothing raises again.
    /// A read, no writer (mdk#2923).
    pub fn content_reports_backfill_complete(&self) -> StorageResult<bool> {
        self.lock()?
            .query_row_cached(
                "SELECT after_order >= through_order FROM content_report_backfill WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .storage()
    }

    /// Repair only indexed deletion, edit and moderation events in the captured
    /// pre-migration prefix. Ordinary history is neither scanned nor reprojected.
    pub fn backfill_content_reports(
        &self,
        limit: usize,
    ) -> StorageResult<Vec<TimelineProjectionUpdate>> {
        let limit = limit.clamp(1, 100);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let (after, through): (i64, i64) = conn.query_row_cached(
                "SELECT after_order, through_order FROM content_report_backfill WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).storage()?;
            if after >= through {
                return Ok(Vec::new());
            }
            let mut stmt = conn.prepare_cached(
                "SELECT group_id_hex, message_id_hex, source_message_id_hex, source_epoch,
                        direction, sender, plaintext, kind, tags_json, recorded_at, received_at,
                        invalidated, invalidation_reason, moderation_grant, insert_order
                 FROM app_events WHERE insert_order > ?1 AND insert_order <= ?2
                   AND kind IN (5,1009,1984,1985,4891)
                 ORDER BY insert_order LIMIT ?3",
            ).storage()?;
            let events = stmt.query_map(
                params![after, through, limit as i64],
                |row| Ok((raw_event_from_row(row)?, row.get::<_, i64>(14)?)),
            ).storage()?.collect::<Result<Vec<_>, _>>().storage()?;
            let mut affected: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for (event, _) in &events {
                backfill_authority_request(&conn, event)?;
                if matches!(event.kind, 1009 | 1984 | 1985 | 4891) {
                    for target in tag_values(&event.tags, "e") {
                        conn.execute_cached(
                            "INSERT OR IGNORE INTO message_modifier_edges (
                                group_id_hex, modifier_message_id_hex, target_message_id_hex,
                                kind, sender, recorded_at
                             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                            params![
                                event.group_id_hex, event.message_id_hex, target,
                                event.kind as i64, event.sender, event.recorded_at as i64,
                            ],
                        ).storage()?;
                    }
                }
                if matches!(event.kind, 1984 | 1985 | 4891) {
                    let deleted = conn
                        .execute_cached(
                            "DELETE FROM message_timeline
                             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                            params![event.group_id_hex, event.message_id_hex],
                        )
                        .storage()?;
                    if deleted > 0 {
                        crate::app::chat_list::invalidate_unprojected_hop_head_unread_readiness_tx(
                            &conn,
                            &event.group_id_hex,
                        )?;
                    }
                }
                let ids = affected_timeline_message_ids_for_parts_tx(
                    &conn, &event.group_id_hex, &event.message_id_hex, event.kind, &event.tags,
                )?;
                let head_hex = crate::app::reinit_lineage::resolve_reinit_head_hex_tx(
                    &conn,
                    &event.group_id_hex,
                )?;
                affected.entry(head_hex).or_default().extend(ids);
            }
            let mut updates = Vec::new();
            for (group, ids) in affected {
                for id in &ids {
                    upsert_message_timeline_projection_for_message_tx(&conn, &group, id)?;
                }
                let messages = timeline_records_by_ids_tx(&conn, &group, ids)?;
                let changes = messages.iter().cloned().map(|message| TimelineMessageChange::Upsert {
                    trigger: TimelineUpdateTrigger::SnapshotRefresh,
                    message: Box::new(message),
                }).collect();
                updates.push(TimelineProjectionUpdate {
                    group_id_hex: group, messages, changes,
                });
            }
            if !updates.is_empty() {
                crate::app::account_projection::bump_chat_list_write_epoch_tx(&conn)?;
            }
            let cursor = if events.len() < limit {
                through
            } else {
                events.last().map_or(through, |(_, order)| *order)
            };
            conn.execute_cached(
                "UPDATE content_report_backfill SET after_order = ?1 WHERE singleton = 1",
                params![cursor],
            ).storage()?;
            Ok(updates)
        })
    }
}

// Historical custom controls had no source-policy verdict. Seed the same
// minimal retry ledger used by live delivery, without copying explanations.
fn backfill_authority_request(conn: &Connection, event: &RawAppEvent) -> StorageResult<()> {
    use cgka_traits::app_event::{MarmotAppEvent, PendingAppMessageAuthority};
    use sha2::{Digest, Sha256};
    if !matches!(
        event.kind,
        MARMOT_APP_EVENT_KIND_REVIEW | MARMOT_APP_EVENT_KIND_REMOVE
    ) {
        return Ok(());
    }
    let unresolved: bool = conn
        .query_row_cached(
            "SELECT authority_state=1 FROM app_events WHERE group_id_hex=?1 AND message_id_hex=?2",
            params![event.group_id_hex, event.message_id_hex],
            |row| row.get(0),
        )
        .storage()?;
    let (Some(source), Some(epoch)) = (&event.source_message_id_hex, event.source_epoch) else {
        return Ok(());
    };
    if !unresolved {
        return Ok(());
    }
    let (Ok(group), Ok(source), Ok(sender)) = (
        hex::decode(&event.group_id_hex),
        hex::decode(source),
        hex::decode(&event.sender),
    ) else {
        return Ok(());
    };
    let inner = MarmotAppEvent::new(
        &event.sender,
        event.recorded_at,
        event.kind,
        event.tags.clone(),
        &event.plaintext,
    );
    if inner.id != event.message_id_hex {
        return Ok(());
    }
    let payload = inner
        .encode()
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let (seconds, expires_at): (Option<i64>, Option<i64>) = conn.query_row_cached(
        "SELECT retention_seconds,retention_expires_at FROM app_events WHERE group_id_hex=?1 AND message_id_hex=?2",
        params![event.group_id_hex,event.message_id_hex],|r|Ok((r.get(0)?,r.get(1)?)),
    ).storage()?;
    let seconds = seconds.map(i64_to_u64).transpose()?;
    let expires_at = expires_at.map(i64_to_u64).transpose()?;
    let request = PendingAppMessageAuthority {
        group_id: cgka_traits::GroupId::new(group.clone()),
        message_id: cgka_traits::MessageId::new(source.clone()),
        epoch: cgka_traits::EpochId(epoch),
        sender: cgka_traits::MemberId::new(sender),
        payload_digest: Sha256::digest(payload).into(),
        retention: seconds.map(|retention_seconds| AppMessageRetentionDecision {
            retention_seconds,
            expires_at,
        }),
    };
    let record = crate::serialize(&request)?;
    crate::cross::authority::request_authority_backfill(conn, &source, &group, &record)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn before_and_after_rebuild(s: &SqliteAppStorage, check: impl Fn()) {
        check();
        s.rebuild_message_timeline_for_group(&id(99)).unwrap();
        check();
    }

    fn timeline_row(s: &SqliteAppStorage, n: u8) -> TimelineMessageRecord {
        s.timeline_message(&id(99), &id(n)).unwrap().unwrap()
    }

    fn withdraw(s: &SqliteAppStorage, n: u8, reason: &str) {
        s.invalidate_app_event_by_source(&id(n), reason).unwrap();
    }

    fn id(n: u8) -> String {
        hex::encode([n; 32])
    }
    fn event(n: u8, sender: u8, kind: u64, tags: Vec<Vec<String>>, text: &str) -> StoredAppEvent {
        StoredAppEvent {
            group_id_hex: id(99),
            message_id_hex: id(n),
            source_message_id_hex: Some(id(n)),
            source_epoch: Some(1),
            direction: "received".into(),
            sender: id(sender),
            plaintext: text.into(),
            kind,
            tags,
            recorded_at: n as u64,
            received_at: n as u64,
            origin_commit_id: None,
            moderation_grant: false,
        }
    }
    fn target() -> StoredAppEvent {
        event(1, 10, 9, vec![], "original")
    }
    fn report(n: u8) -> StoredAppEvent {
        event(
            n,
            11,
            1984,
            vec![
                vec!["e".into(), id(1), "spam".into()],
                vec!["p".into(), id(10)],
            ],
            "quoted explanation",
        )
    }
    fn dismiss(n: u8, reports: &[u8]) -> StoredAppEvent {
        let ns = cgka_traits::reporting::REPORT_REVIEW_NAMESPACE;
        let mut tags = vec![
            vec!["L".into(), ns.into()],
            vec!["l".into(), "dismissed".into(), ns.into()],
        ];
        tags.extend(reports.iter().map(|n| vec!["e".into(), id(*n)]));
        event(n, 20, 1985, tags, "admin explanation")
    }
    fn removal(n: u8, target: u8) -> StoredAppEvent {
        event(
            n,
            20,
            4891,
            vec![vec!["e".into(), id(target)]],
            r#"{"v":1,"action":"remove"}"#,
        )
    }
    fn authority(grant: bool) -> AppMessageAuthority {
        AppMessageAuthority {
            source_context: [42; 32],
            moderation_grant: grant,
        }
    }
    fn record(s: &SqliteAppStorage, e: &StoredAppEvent) {
        let proof =
            cgka_traits::reporting::requires_source_authority(e.kind).then(|| authority(true));
        s.record_app_event_with_source(e, None, proof).unwrap();
    }
    fn page(s: &SqliteAppStorage) -> ContentReportPage {
        s.content_reports(&id(99), None, None, 100).unwrap()
    }
    #[test]
    fn deletion_provenance_survives_reload_and_rebuild_and_updates_dependents() {
        use crate::{DeletionSource, SqlCipherKey};
        for admin_is_author in [false, true] {
            for reverse in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("provenance.db");
                let key = SqlCipherKey::raw([0x07; 32]);
                let s = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
                let author = if admin_is_author { 20 } else { 10 };
                record(&s.app_storage(), &event(1, author, 9, vec![], "original"));
                let mut complaint = report(5);
                complaint.tags[1][1] = id(author);
                record(&s.app_storage(), &complaint);
                record(
                    &s.app_storage(),
                    &event(2, 11, 9, vec![vec!["e".into(), id(1)]], "reply"),
                );
                let mut author_delete = event(3, author, 5, vec![vec!["e".into(), id(1)]], "");
                let mut admin_delete = removal(4, 1);
                // Same authenticated timestamp: event id resolves the tie, not arrival order.
                author_delete.recorded_at = 10;
                admin_delete.recorded_at = 10;
                if reverse {
                    record(&s.app_storage(), &admin_delete);
                    record(&s.app_storage(), &author_delete);
                } else {
                    record(&s.app_storage(), &author_delete);
                    assert_eq!(
                        timeline_row(&s.app_storage(), 1).deletion_source,
                        DeletionSource::Author
                    );
                    let update = s
                        .app_storage()
                        .record_app_event_with_source(&admin_delete, None, Some(authority(true)))
                        .unwrap();
                    assert!(
                        update.messages.iter().any(|m| m.message_id_hex == id(1)
                            && m.deletion_source == DeletionSource::Admin)
                    );
                    assert!(update.messages.iter().any(|m| {
                        m.message_id_hex == id(2)
                            && m.reply_preview
                                .as_ref()
                                .is_some_and(|p| p.deletion_source == DeletionSource::Admin)
                    }));
                }
                drop(s);
                let s = SqliteAccountStorage::open_encrypted(&path, &key)
                    .unwrap()
                    .app_storage();
                before_and_after_rebuild(&s, || {
                    let row = timeline_row(&s, 1);
                    assert!(row.deleted);
                    assert!(row.plaintext.is_empty());
                    assert_eq!(row.kind, 9);
                    assert_eq!(row.deletion_source, DeletionSource::Admin);
                    assert_eq!(row.deleted_by_message_id_hex, Some(id(4)));
                    assert_eq!(
                        s.reported_message(&id(99), &id(1))
                            .unwrap()
                            .unwrap()
                            .deletion_source,
                        row.deletion_source
                    );
                    let reply = timeline_row(&s, 2).reply_preview.unwrap();
                    assert_eq!(reply.deletion_source, row.deletion_source);
                    assert!(reply.plaintext.is_empty());
                });
                withdraw(&s, 4, "LosingBranch");
                assert_eq!(timeline_row(&s, 1).deletion_source, DeletionSource::Author);
                withdraw(&s, 3, "LosingBranch");
                withdraw(&s, 1, "LosingBranch");
                let row = timeline_row(&s, 1);
                assert!(!row.deleted);
                assert_eq!(row.deletion_source, DeletionSource::Unknown);
                assert_eq!(row.invalidation_status.as_deref(), Some("LosingBranch"));
            }
        }
    }

    #[test]
    fn report_and_label_dependencies_can_arrive_in_any_order() {
        let events = [target(), report(2), dismiss(3, &[2])];
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let s = SqliteAccountStorage::in_memory().unwrap().app_storage();
            for n in order {
                record(&s, &events[n]);
            }
            assert!(page(&s).reports[0].dismissed);
            let messages = s
                .message_timeline(TimelineMessageQuery::default())
                .unwrap()
                .messages;
            assert_eq!(messages.len(), 1);
            assert!(messages[0].has_reports);
            let before = page(&s);
            s.rebuild_message_timeline_for_group(&id(99)).unwrap();
            assert_eq!(page(&s), before);
        }
    }
    #[test]
    fn reports_and_admin_labels_remain_independent_events() {
        let s = SqliteAccountStorage::in_memory().unwrap().app_storage();
        for e in [
            target(),
            report(2),
            dismiss(3, &[2]),
            report(4),
            dismiss(5, &[2]),
        ] {
            record(&s, &e);
        }
        // Re-delivery of an event is idempotent, but a distinct report from the
        // same account is not coalesced with it.
        record(&s, &report(2));
        let reports = page(&s).reports;
        assert_eq!(reports.len(), 2);
        assert!(reports[0].dismissed);
        assert!(!reports[1].dismissed);
        let labels = s.report_dismissals(&id(99), &id(2), None, 10).unwrap();
        assert_eq!(
            labels
                .labels
                .iter()
                .map(|l| l.event_id_hex.clone())
                .collect::<Vec<_>>(),
            vec![id(3), id(5)]
        );
        withdraw(&s, 3, "withdrawn");
        assert!(page(&s).reports[0].dismissed);
        withdraw(&s, 5, "withdrawn");
        assert!(!page(&s).reports[0].dismissed);
        withdraw(&s, 2, "withdrawn");
        withdraw(&s, 4, "withdrawn");
        assert!(!timeline_row(&s, 1).has_reports);
    }
    #[test]
    fn only_same_group_reports_and_source_authorized_labels_take_effect() {
        let s = SqliteAccountStorage::in_memory().unwrap().app_storage();
        record(&s, &report(2));
        let mut wrong = report(3);
        wrong.tags[1][1] = id(12);
        record(&s, &wrong);
        record(&s, &target());
        assert_eq!(page(&s).reports.len(), 1);
        let mut cross = dismiss(4, &[2]);
        cross.group_id_hex = id(98);
        record(&s, &cross);
        s.record_app_event_with_source(&dismiss(5, &[2]), None, Some(authority(false)))
            .unwrap();
        s.record_app_event_with_source(&dismiss(6, &[2]), None, None)
            .unwrap();
        assert!(!page(&s).reports[0].dismissed);
        assert!(
            s.finalize_app_event_authority(&id(99), &id(6), None)
                .unwrap()
                .is_none()
        );
        assert!(!page(&s).reports[0].dismissed);
        s.finalize_app_event_authority(&id(99), &id(6), Some(authority(true)))
            .unwrap();
        assert!(page(&s).reports[0].dismissed);
        // A later policy verdict cannot overwrite established source evidence.
        s.finalize_app_event_authority(&id(99), &id(6), Some(authority(false)))
            .unwrap();
        assert!(page(&s).reports[0].dismissed);
    }
    #[test]
    fn removal_requires_resolved_source_authority_in_both_projections() {
        // Exercise controls both before and after their target arrives.
        for control_first in [false, true] {
            let s = SqliteAccountStorage::in_memory().unwrap().app_storage();
            if !control_first {
                record(&s, &target());
            }
            s.record_app_event_with_source(&removal(2, 1), None, Some(authority(false)))
                .unwrap();
            s.record_app_event_with_source(&removal(3, 1), None, None)
                .unwrap();
            if control_first {
                record(&s, &target());
            }
            let assert_projection = |deleted: bool| {
                before_and_after_rebuild(&s, || {
                    let m = timeline_row(&s, 1);
                    assert_eq!(m.deleted, deleted);
                    assert_eq!(
                        m.deletion_source,
                        if deleted {
                            crate::DeletionSource::Admin
                        } else {
                            crate::DeletionSource::Unknown
                        }
                    );
                    assert_eq!(m.plaintext, if deleted { "" } else { "original" });
                });
            };
            assert_projection(false);
            // Unavailable proof is retryable and has no deletion effect.
            s.finalize_app_event_authority(&id(99), &id(3), None)
                .unwrap();
            assert_projection(false);
            // A resolved denial cannot later be promoted to a grant.
            s.finalize_app_event_authority(&id(99), &id(2), Some(authority(true)))
                .unwrap();
            assert_projection(false);
            // Only the pending control can acquire its source-state verdict.
            s.finalize_app_event_authority(&id(99), &id(3), Some(authority(true)))
                .unwrap();
            assert_projection(true);
            s.finalize_app_event_authority(&id(99), &id(3), Some(authority(false)))
                .unwrap();
            assert_projection(true);
            // Convergence withdrawal, unlike demotion, removes its effect.
            withdraw(&s, 3, "withdrawn");
            assert_projection(false);
        }
    }
    #[test]
    fn removal_hides_original_and_late_edits_without_erasing_reports() {
        let events = [
            target(),
            report(2),
            removal(3, 1),
            event(4, 10, 1009, vec![vec!["e".into(), id(1)]], "late edit"),
            dismiss(5, &[2]),
        ];
        for order in [[0, 1, 2, 3, 4], [2, 3, 4, 1, 0], [4, 3, 2, 1, 0]] {
            let s = SqliteAccountStorage::in_memory().unwrap().app_storage();
            for n in order {
                record(&s, &events[n]);
            }
            before_and_after_rebuild(&s, || {
                let m = timeline_row(&s, 1);
                assert!(m.deleted && m.plaintext.is_empty());
                assert!(m.media.is_none());
                assert_eq!(page(&s).reports[0].explanation, "quoted explanation");
            });
            // Convergence withdrawal is different from a dismissal. Suppression
            // must remain reversible while the underlying events are retained.
            withdraw(&s, 3, "withdrawn");
            let m = timeline_row(&s, 1);
            assert!(!m.deleted);
            assert_eq!(m.plaintext, "late edit");
        }
    }
    #[test]
    fn expiry_of_target_does_not_expire_report_explanations() {
        let s = SqliteAccountStorage::in_memory().unwrap().app_storage();
        s.record_app_event_with_source(
            &target(),
            Some(AppMessageRetentionDecision {
                retention_seconds: 10,
                expires_at: Some(11),
            }),
            None,
        )
        .unwrap();
        record(&s, &report(2));
        s.secure_prune_expired_app_events(&id(99), 11, &id(10), &|_, _| false)
            .unwrap();
        assert!(s.timeline_message(&id(99), &id(1)).unwrap().is_none());
        assert_eq!(page(&s).reports[0].explanation, "quoted explanation");
        s.secure_prune_app_events_before(&id(99), 3, &id(10), &|_, _| false)
            .unwrap();
        assert!(page(&s).reports.is_empty());
    }
    #[test]
    fn report_hydration_batches_queries_and_matches_group_message_and_author() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::cell::Cell;
        thread_local! { static QUERIES: Cell<usize> = const { Cell::new(0) }; }
        fn trace(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(statement, _) = event
                && statement.sql().contains("content_reports")
            {
                QUERIES.with(|count| count.set(count.get() + 1));
            }
        }
        let s = SqliteAccountStorage::in_memory().unwrap();
        let s_app = s.app_storage();
        record(&s_app, &target());
        record(&s_app, &report(2));
        record(&s_app, &report(3));
        let template = s_app.timeline_message(&id(99), &id(1)).unwrap().unwrap();
        let count = 2 * (SQLITE_BIND_PARAMETER_CHUNK / 4) + 1;
        let mut messages = (0..count)
            .map(|n| {
                let mut m = template.clone();
                match n % 4 {
                    1 => m.group_id_hex = id(98),
                    2 => m.message_id_hex = id(4),
                    3 => m.sender = id(12),
                    _ => {}
                }
                m
            })
            .collect::<Vec<_>>();
        let mut conn = s.lock().unwrap();
        QUERIES.with(|count| count.set(0));
        conn.trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace))
            .unwrap();
        hydrate(&conn, &mut messages).unwrap();
        // 1 rarray existence check across both groups + 1 batched json_each probe
        // for the reported group (no chunking even past SQLITE_BIND_PARAMETER_CHUNK / 4).
        assert_eq!(QUERIES.with(Cell::get), 2);
        for (n, m) in messages.iter().enumerate() {
            assert_eq!(m.has_reports, n % 4 == 0);
        }
        // Unreported group clears any stale true flag in 1 O(log N) existence seek.
        let mut unreported = vec![template.clone(); 5];
        for m in &mut unreported {
            m.group_id_hex = id(98);
            m.has_reports = true;
        }
        hydrate(&conn, &mut unreported).unwrap();
        assert_eq!(QUERIES.with(Cell::get), 3);
        assert!(unreported.iter().all(|m| !m.has_reports));

        hydrate(&conn, &mut []).unwrap();
        assert_eq!(QUERIES.with(Cell::get), 3, "empty pages need no query");

        // Verify EXPLAIN QUERY PLAN seeks `content_reports_target` for both shapes.
        let sample_targets = serde_json::to_string(&[(0usize, &id(1), &id(10))]).unwrap();
        for (label, sql, single) in [
            ("single-hop", HYDRATE_SINGLE_GROUP_REPORTS_SQL, true),
            ("multi-hop", HYDRATE_MULTI_GROUP_REPORTS_SQL, false),
        ] {
            let explain = format!("EXPLAIN QUERY PLAN {sql}");
            let mut stmt = conn.prepare(&explain).unwrap();
            let plan = if single {
                stmt.query_map(params![&id(99), &sample_targets], |r| r.get::<_, String>(3))
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap()
            } else {
                let hops = [id(99), id(98)];
                stmt.query_map(
                    params![
                        crate::text_array(hops.iter().map(String::as_str)),
                        &sample_targets
                    ],
                    |r| r.get::<_, String>(3),
                )
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            }
            .join("\n")
            .to_ascii_lowercase();
            assert!(
                plan.contains("using index content_reports_target"),
                "{label} report hydration must seek content_reports_target: {plan}"
            );
            assert!(
                !plan.contains("scan content_reports"),
                "{label} report hydration must not scan content_reports: {plan}"
            );
        }
        conn.trace_v2(
            TraceEventCodes::empty(),
            None::<fn(rusqlite::trace::TraceEvent<'_>)>,
        )
        .unwrap();
    }
    #[test]
    fn indexed_report_and_label_pages_are_bounded() {
        let s = SqliteAccountStorage::in_memory().unwrap().app_storage();
        record(&s, &target());
        for n in 20..130 {
            record(&s, &report(n));
        }
        let first = s
            .content_reports(&id(99), Some(&id(1)), None, 1000)
            .unwrap();
        assert_eq!(first.reports.len(), 100);
        let second = s
            .content_reports(&id(99), Some(&id(1)), first.next_cursor.as_deref(), 100)
            .unwrap();
        assert_eq!(second.reports.len(), 10);
        assert!(second.next_cursor.is_none());
        for n in 130..240 {
            record(&s, &dismiss(n, &[20]));
        }
        let first = s.report_dismissals(&id(99), &id(20), None, 1000).unwrap();
        assert_eq!(first.labels.len(), 100);
        let second = s
            .report_dismissals(&id(99), &id(20), first.next_cursor.as_deref(), 100)
            .unwrap();
        assert_eq!(second.labels.len(), 10);
        assert!(second.next_cursor.is_none());
    }
    #[test]
    fn projection_failure_rolls_back_raw_event_and_retry_is_safe() {
        let s = SqliteAccountStorage::in_memory().unwrap();
        let s_app = s.app_storage();
        record(&s_app, &target());
        s.lock().unwrap().execute_batch("CREATE TRIGGER fail_report BEFORE INSERT ON content_reports BEGIN SELECT RAISE(ABORT,'injected'); END").unwrap();
        let refused = s_app.record_app_event(&report(2));
        assert!(
            matches!(&refused, Err(StorageError::Backend(message)) if message == "injected"),
            "{refused:?}"
        );
        assert!(
            raw_app_event_tx(&s.lock().unwrap(), &id(99), &id(2))
                .unwrap()
                .is_none()
        );
        assert!(
            !s_app
                .timeline_message(&id(99), &id(1))
                .unwrap()
                .unwrap()
                .has_reports
        );
        s.lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_report")
            .unwrap();
        record(&s_app, &report(2));
        assert_eq!(page(&s_app).reports.len(), 1);
    }
    #[test]
    fn bounded_backfill_restores_individual_reports_and_progress() {
        let s = SqliteAccountStorage::in_memory().unwrap();
        let s_app = s.app_storage();
        for e in [
            target(),
            report(2),
            dismiss(3, &[2]),
            event(4, 10, 1009, vec![vec!["e".into(), id(1)]], "edit"),
            event(5, 10, 5, vec![vec!["e".into(), id(1)]], ""),
        ] {
            record(&s_app, &e);
        }
        s.lock().unwrap().execute_batch("DELETE FROM content_reports; DELETE FROM message_modifier_edges WHERE kind IN (1009,1984,1985,4891); UPDATE message_timeline SET deleted=0,plaintext='stale'; UPDATE content_report_backfill SET after_order=0,through_order=(SELECT MAX(insert_order) FROM app_events)").unwrap();
        for expected in 2..=5 {
            s_app.backfill_content_reports(1).unwrap();
            let progress: i64 = s
                .lock()
                .unwrap()
                .query_row("SELECT after_order FROM content_report_backfill", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(progress, expected);
        }
        assert!(page(&s_app).reports[0].dismissed);
        let message = s_app.timeline_message(&id(99), &id(1)).unwrap().unwrap();
        assert!(message.deleted && message.plaintext.is_empty());
        assert!(s_app.timeline_message(&id(99), &id(4)).unwrap().is_none());
        assert!(s_app.backfill_content_reports(1).unwrap().is_empty());
    }
    #[test]
    fn bounded_backfill_queues_canonical_unresolved_control_authority() {
        use crate::base::test_support::{sample_group, sample_message};
        use cgka_traits::storage::MessageStorage;
        use cgka_traits::{EpochId, GroupId, MemberId, MessageId};
        use sha2::{Digest, Sha256};

        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let group = GroupId::new(vec![99; 16]);
        store.put_group(&sample_group(group.clone(), 7, 0)).unwrap();
        let mut expected = Vec::new();
        for (n, template, retention) in [
            (2, dismiss(2, &[1]), None),
            (
                3,
                removal(3, 1),
                Some(AppMessageRetentionDecision::new(3, 60)),
            ),
        ] {
            let inner = MarmotAppEvent::new(
                template.sender,
                template.recorded_at,
                template.kind,
                template.tags,
                template.plaintext,
            );
            let payload = inner.encode().unwrap();
            let inner = MarmotAppEvent::decode(&payload).unwrap();
            let source = MessageId::new(vec![n; 32]);
            let mut message = sample_message(source.clone(), group.clone(), 7);
            message.payload = payload.clone();
            store.put_message(&message).unwrap();
            app.record_app_event_with_source(
                &StoredAppEvent {
                    group_id_hex: hex::encode(group.as_slice()),
                    message_id_hex: inner.id,
                    source_message_id_hex: Some(hex::encode(source.as_slice())),
                    source_epoch: Some(7),
                    direction: "received".into(),
                    sender: inner.pubkey,
                    plaintext: inner.content,
                    kind: inner.kind,
                    tags: inner.tags,
                    recorded_at: inner.created_at,
                    received_at: inner.created_at,
                    origin_commit_id: None,
                    moderation_grant: false,
                },
                retention,
                None,
            )
            .unwrap();
            expected.push(cgka_traits::app_event::PendingAppMessageAuthority {
                group_id: group.clone(),
                message_id: source,
                epoch: EpochId(7),
                sender: MemberId::new(vec![20; 32]),
                payload_digest: Sha256::digest(&payload).into(),
                retention,
            });
        }
        assert!(
            store
                .pending_application_authority_batch(None, 100)
                .unwrap()
                .is_empty()
        );
        // Capture the historical prefix the migration schedules. The live app
        // recording path above supplies canonical, unresolved source evidence.
        store
            .lock()
            .unwrap()
            .execute_batch(
                "UPDATE content_report_backfill SET after_order=0,
             through_order=(SELECT MAX(insert_order) FROM app_events)",
            )
            .unwrap();
        for count in 1..=2 {
            app.backfill_content_reports(1).unwrap();
            assert_eq!(
                store
                    .pending_application_authority_batch(None, 100)
                    .unwrap(),
                expected[..count],
                "each bounded producer step must queue its source-bound request",
            );
        }
        assert!(app.backfill_content_reports(1).unwrap().is_empty());
        assert_eq!(
            store
                .pending_application_authority_batch(None, 100)
                .unwrap(),
            expected
        );
    }
    #[test]
    fn blocking_does_not_filter_report_records_or_labels() {
        let s = SqliteAccountStorage::in_memory().unwrap();
        let s_app = s.app_storage();
        for e in [target(), report(2), dismiss(3, &[2])] {
            record(&s_app, &e);
        }
        s.lock()
            .unwrap()
            .execute(
                "INSERT INTO user_blocks VALUES(?1,0,0),(?2,0,0)",
                params![id(11), id(20)],
            )
            .unwrap();
        let dismissals = s_app.report_dismissals(&id(99), &id(2), None, 10).unwrap();
        assert_eq!(dismissals.labels.len(), 1);
        assert_eq!(dismissals.labels[0].event_id_hex, id(3));
        assert!(page(&s_app).reports[0].dismissed);
        assert_eq!(page(&s_app).reports[0].reporter, id(11));
        s.lock()
            .unwrap()
            .execute("INSERT INTO user_blocks VALUES(?1,0,0)", params![id(10)])
            .unwrap();
        assert!(s_app.timeline_message(&id(99), &id(1)).unwrap().is_none());
        assert_eq!(
            s_app
                .reported_message(&id(99), &id(1))
                .unwrap()
                .unwrap()
                .plaintext,
            "original"
        );
        record(&s_app, &removal(4, 1));
        let current = s_app.reported_message(&id(99), &id(1)).unwrap().unwrap();
        assert!(current.deleted && current.plaintext.is_empty());
        // It reads past blocks only for a reported message, so it is never a
        // by-id read of any other message from a blocked sender.
        record(&s_app, &event(6, 10, 9, vec![], "never reported"));
        assert!(s_app.timeline_message(&id(99), &id(6)).unwrap().is_none());
        assert!(s_app.reported_message(&id(99), &id(6)).unwrap().is_none());
    }
    #[test]
    fn new_kind_five_is_author_only_but_existing_legacy_tombstones_survive() {
        let authority = Some(AppMessageAuthority {
            source_context: [1; 32],
            moderation_grant: true,
        });
        let mut deletion = event(2, 20, 5, vec![vec!["e".into(), id(1)]], "");
        deletion.moderation_grant = true;
        let s = SqliteAccountStorage::in_memory().unwrap().app_storage();
        s.record_app_event(&target()).unwrap();
        s.record_app_event_with_source(&deletion, None, authority)
            .unwrap();
        before_and_after_rebuild(&s, || assert!(!timeline_row(&s, 1).deleted));
        s.record_app_event_with_source(
            &event(3, 10, 5, vec![vec!["e".into(), id(1)]], ""),
            None,
            authority,
        )
        .unwrap();
        assert!(timeline_row(&s, 1).deleted);
        let legacy = SqliteAccountStorage::in_memory().unwrap().app_storage();
        legacy.record_app_event(&target()).unwrap();
        legacy.record_app_event(&deletion).unwrap();
        legacy
            .record_app_event_with_source(&deletion, None, None)
            .unwrap();
        legacy
            .record_app_event_with_source(&deletion, None, authority)
            .unwrap();
        before_and_after_rebuild(&legacy, || {
            let row = timeline_row(&legacy, 1);
            assert!(row.deleted);
            assert!(row.plaintext.is_empty());
            assert_eq!(row.deleted_by_message_id_hex, Some(id(2)));
            assert_eq!(row.deletion_source, crate::DeletionSource::Unknown);
        });
    }
    #[test]
    fn deleted_custom_tags_are_masked_on_reads_and_restored_on_withdrawal() {
        let s = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let tags = vec![vec!["title".into(), "classified title".into()]];
        record(&s, &event(1, 10, 30402, tags.clone(), "listing"));
        record(&s, &event(2, 10, 5, vec![vec!["e".into(), id(1)]], ""));
        before_and_after_rebuild(&s, || {
            let row = timeline_row(&s, 1);
            assert!(row.deleted && row.tags.is_empty() && row.plaintext.is_empty());
            let page = s.message_timeline(TimelineMessageQuery::default()).unwrap();
            assert!(
                page.messages
                    .iter()
                    .find(|m| m.message_id_hex == id(1))
                    .unwrap()
                    .tags
                    .is_empty()
            );
        });
        withdraw(&s, 2, "LosingBranch");
        let row = timeline_row(&s, 1);
        assert!(!row.deleted);
        assert_eq!(row.tags, tags);
    }

    #[test]
    fn admin_deletion_masks_media_reply_search_and_edit_history() {
        let s = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let mut message = target();
        message.tags.push(vec![
            "imeta".into(),
            "url https://example.com/image.png".into(),
            "m image/png".into(),
        ]);
        record(&s, &message);
        assert!(timeline_row(&s, 1).media.is_some());
        record(&s, &event(6, 12, 9, vec![vec!["q".into(), id(1)]], "reply"));
        for e in [
            report(2),
            removal(5, 1),
            event(3, 10, 1009, vec![vec!["e".into(), id(1)]], "edited"),
        ] {
            record(&s, &e);
        }
        before_and_after_rebuild(&s, || {
            let message = s.reported_message(&id(99), &id(1)).unwrap().unwrap();
            assert!(message.deleted && message.plaintext.is_empty() && message.media.is_none());
            assert!(message.tags.is_empty());
            let preview = timeline_row(&s, 6).reply_preview.unwrap();
            assert!(preview.deleted && preview.plaintext.is_empty() && preview.media.is_none());
            assert!(
                s.message_edit_history(&id(99), &id(1), None, 10)
                    .unwrap()
                    .versions
                    .is_empty()
            );
            for search in ["original", "edited"] {
                assert!(
                    s.message_timeline(TimelineMessageQuery {
                        search: Some(search.into()),
                        ..Default::default()
                    })
                    .unwrap()
                    .messages
                    .is_empty()
                );
            }
        });
    }
    #[test]
    fn expired_deletion_evidence_prevents_late_content_resurrection() {
        let s = SqliteAccountStorage::in_memory().unwrap().app_storage();
        for e in [target(), removal(2, 1)] {
            record(&s, &e);
        }
        s.secure_prune_app_events_before(&id(99), 3, &id(10), &|_, _| false)
            .unwrap();
        assert!(s.timeline_message(&id(99), &id(1)).unwrap().is_none());
        record(&s, &target());
        record(
            &s,
            &event(3, 10, 1009, vec![vec!["e".into(), id(1)]], "late edit"),
        );
        record(&s, &report(4));
        s.rebuild_message_timeline_for_group(&id(99)).unwrap();
        assert!(s.timeline_message(&id(99), &id(1)).unwrap().is_none());
        assert!(s.reported_message(&id(99), &id(1)).unwrap().is_none());
        assert_eq!(page(&s).reports[0].explanation, "quoted explanation");
        withdraw(&s, 2, "withdrawn");
        assert!(s.timeline_message(&id(99), &id(1)).unwrap().is_none());

        // The evidence kept for an expired kind-5 is scrubbed to its target
        // reference and kind: no relay hint, marker, or text-bearing tag.
        let s = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let mut author_delete = event(
            5,
            10,
            5,
            vec![
                vec!["e".into(), id(1), "relay".into(), "marker".into()],
                vec!["k".into(), "9".into()],
                vec!["alt".into(), "the deleted text".into()],
            ],
            "",
        );
        author_delete.recorded_at = 2;
        for e in [target(), author_delete] {
            record(&s, &e);
        }
        s.secure_prune_app_events_before(&id(99), 3, &id(10), &|_, _| false)
            .unwrap();
        assert_eq!(
            raw_app_event_tx(&s.lock().unwrap(), &id(99), &id(5))
                .unwrap()
                .expect("deletion evidence is kept")
                .tags,
            vec![
                vec!["e".to_owned(), id(1)],
                vec!["k".to_owned(), "9".to_owned()]
            ]
        );
    }
    fn imported(e: &StoredAppEvent, grant: Option<bool>) -> crate::ImportedAppEvent {
        crate::ImportedAppEvent {
            message_id_hex: e.message_id_hex.clone(),
            source_epoch: 1,
            sender: e.sender.clone(),
            plaintext: e.plaintext.clone(),
            kind: e.kind,
            tags: e.tags.clone(),
            created_at: e.recorded_at,
            retention: None,
            moderation_grant: grant,
            file_keys: Vec::new(),
        }
    }
    // mdk#2628 4.2a: an imported control takes the sending device's verdict,
    // and has no authority without one.
    #[test]
    fn an_imported_removal_or_dismissal_takes_the_senders_verdict() {
        for (grant, applies) in [(None, false), (Some(false), false), (Some(true), true)] {
            let s = SqliteAccountStorage::in_memory().unwrap().app_storage();
            record(&s, &target());
            record(&s, &report(2));
            s.import_app_events(
                &id(99),
                &[7; 32],
                &[
                    imported(&removal(3, 1), grant),
                    imported(&dismiss(4, &[2]), grant),
                ],
                100,
            )
            .unwrap();
            before_and_after_rebuild(&s, || {
                let m = timeline_row(&s, 1);
                assert_eq!(m.deleted, applies);
                assert_eq!(page(&s).reports[0].dismissed, applies);
            });
            // A live copy that arrives later with its own verdict settles only a
            // removal imported without one.
            record(&s, &removal(3, 1));
            assert_eq!(timeline_row(&s, 1).deleted, grant.unwrap_or(true));
        }
    }

    #[test]
    fn reinit_removal_rebuild_and_expired_target_retention_span_lineage() {
        use cgka_traits::app_event::AppMessageRetentionDecision;
        use cgka_traits::group::GroupReInitLineageEdge;
        use cgka_traits::storage::GroupStorage;
        use cgka_traits::transport::Timestamp;
        use cgka_traits::types::{EpochId, GroupId};

        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let g1 = id(91);
        let g2 = id(92);
        for g in [&g1, &g2] {
            store
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES (?1, '', 'member', 100)",
                    [g],
                )
                .unwrap();
        }
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
                successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
                old_group_epoch: EpochId(1),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(150),
            })
            .unwrap();
        store
            .stitch_all_pending_reinit_continuity(200, "", &|_, _| false)
            .unwrap();

        let mut g1_target = target();
        g1_target.group_id_hex = g1.clone();
        record(&app, &g1_target);
        let mut g2_removal = removal(2, 1);
        g2_removal.group_id_hex = g2.clone();
        g2_removal.moderation_grant = true;
        record(&app, &g2_removal);

        app.rebuild_message_timeline_for_group(&g2).unwrap();
        assert!(
            app.timeline_message(&g2, &id(1)).unwrap().unwrap().deleted,
            "cross-hop moderator removal in G2 must survive timeline rebuild"
        );

        // Expired target in G1 fences report in G2 across lineage without resurrection.
        let mut exp_target = event(10, 2, 9, Vec::new(), "ephemeral in g1");
        exp_target.group_id_hex = g1.clone();
        exp_target.recorded_at = 10;
        app.record_app_event_with_retention(
            &exp_target,
            Some(AppMessageRetentionDecision {
                retention_seconds: 10,
                expires_at: Some(20),
            }),
        )
        .unwrap();
        let mut cross_report = report(11);
        cross_report.group_id_hex = g2.clone();
        cross_report.tags = vec![
            vec!["e".into(), id(10), "spam".into()],
            vec!["p".into(), id(2)],
        ];
        record(&app, &cross_report);
        let mut cross_removal = removal(12, 10);
        cross_removal.group_id_hex = g2.clone();
        cross_removal.moderation_grant = true;
        cross_removal.recorded_at = 10;
        app.record_app_event_with_retention(
            &cross_removal,
            Some(AppMessageRetentionDecision {
                retention_seconds: 10,
                expires_at: Some(20),
            }),
        )
        .unwrap();
        assert_eq!(
            app.content_reports(&g2, None, None, 10)
                .unwrap()
                .reports
                .len(),
            1
        );
        app.secure_prune_expired_app_events(&g2, 20, "me", &|_, _| false)
            .unwrap();
        app.secure_prune_expired_app_events(&g1, 20, "me", &|_, _| false)
            .unwrap();
        // Recording a forged target on G1 or G2 after G1 target expired stays fenced.
        let mut forged = exp_target.clone();
        let forged_g1_outcome = app.record_app_event(&forged).unwrap();
        assert_eq!(forged_g1_outcome.group_id_hex, g2);
        forged.group_id_hex = g2.clone();
        record(&app, &forged);
        assert!(app.timeline_message(&g2, &id(10)).unwrap().is_none());
    }

    #[test]
    fn rebuild_message_timeline_refreshes_only_reported_targets() {
        // mdk#4517: full timeline rebuild must reconcile only targets with
        // existing content_reports or kind-1984 modifier edges, avoiding an
        // N+1 report query loop across unreported chat messages.
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let group = id(99);
        record(&app, &target());
        record(&app, &report(2));
        for n in 20u8..120u8 {
            record(&app, &event(n, 10, 9, Vec::new(), "unreported chat"));
        }
        // Record a second report targeting id(20), then mark its app_event
        // invalidated directly without touching content_reports so the stale
        // projection row obeys FK constraints and refresh_chain must clean it up.
        let mut stale_report = event(
            3,
            11,
            1984,
            vec![
                vec!["e".into(), id(20), "spam".into()],
                vec!["p".into(), id(10)],
            ],
            "stale report",
        );
        stale_report.recorded_at = 5;
        record(&app, &stale_report);
        assert!(
            app.timeline_message(&group, &id(20))
                .unwrap()
                .unwrap()
                .has_reports
        );
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "UPDATE app_events SET invalidated = 1 WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![&group, id(3)],
            )
            .unwrap();
            conn.execute(
                "DELETE FROM message_modifier_edges WHERE group_id_hex = ?1 AND modifier_message_id_hex = ?2",
                params![&group, id(3)],
            )
            .unwrap();
        }
        app.rebuild_message_timeline_for_group(&group).unwrap();

        let reports = app.content_reports(&group, None, None, 10).unwrap().reports;
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].message_id_hex, id(1));
        assert!(
            app.timeline_message(&group, &id(1))
                .unwrap()
                .unwrap()
                .has_reports
        );
        assert!(
            !app.timeline_message(&group, &id(20))
                .unwrap()
                .unwrap()
                .has_reports
        );

        // Measure `rebuild_message_timeline_for_group_tx` end-to-end (not just
        // `refresh_chain` in isolation): with 101 chat messages and only 1
        // reported target, the full rebuild must issue O(1) `content_reports`
        // statements rather than an N+1 per-chat report reconciliation loop.
        use crate::base::query_work_test_support::{QUERY_MEASUREMENT, measured};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let _measurement = QUERY_MEASUREMENT.lock().unwrap();
        let report_statements = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&report_statements);
        {
            let mut conn = store.lock().unwrap();
            conn.trace_v2(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
                Some(move |event: rusqlite::trace::TraceEvent<'_>| {
                    if let rusqlite::trace::TraceEvent::Stmt(stmt, _) = event
                        && stmt.sql().contains("content_reports")
                    {
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                }),
            )
            .unwrap();
        }
        {
            let conn = store.lock().unwrap();
            crate::app::timeline::rebuild_message_timeline_for_group_tx(&conn, &group).unwrap();
        }
        store
            .lock()
            .unwrap()
            .trace_v2(
                rusqlite::trace::TraceEventCodes::empty(),
                None::<fn(rusqlite::trace::TraceEvent<'_>)>,
            )
            .unwrap();
        let report_stmt_count = report_statements.load(Ordering::SeqCst);
        assert!(
            report_stmt_count <= 8,
            "rebuild_message_timeline_for_group_tx issued {report_stmt_count} content_reports statements across 101 chats (expected O(1) via refresh_chain)"
        );
        measured(
            &store,
            "rebuild_message_timeline_for_group_tx on 101 chats / 1 report",
            35_000,
            || {
                let conn = store.lock().unwrap();
                crate::app::timeline::rebuild_message_timeline_for_group_tx(&conn, &group).unwrap();
            },
        );
    }

    #[test]
    fn backfill_content_reports_advances_foreign_app_write_epoch_for_deletion_and_existing_edit_edge()
     {
        // mdk#4517: standalone `backfill_content_reports` can repair
        // `message_timeline` without writing any triggered durable table (a
        // historical `kind = 5` deletion skips modifier-edge insertion, and a
        // historical edit whose `message_modifier_edges` row already exists
        // hits `INSERT OR IGNORE`). Both paths must bump
        // `app_chat_list_write_epoch` so another connection invalidates its
        // warmed chat-list preview.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("backfill-epoch.db");
        let key = crate::SqlCipherKey::raw([0x63; 32]);
        let observer = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let writer = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let obs_app = observer.app_storage();
        let w_app = writer.app_storage();
        let group = id(99);
        let read_msg = id(5);
        let target_del = id(10);
        let target_edit = id(20);

        w_app
            .save_account_projection_state(
                &crate::StoredAccountState {
                    label: "alice".to_owned(),
                    seen_events: Vec::new(),
                    last_transport_timestamp: Some(10),
                    groups: vec![crate::StoredAccountGroup {
                        group_id_hex: group.clone(),
                        endpoint: "wss://relay.example".to_owned(),
                        profile_name: "Backfill Chat".to_owned(),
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
                },
                32,
                300,
            )
            .unwrap();
        // Record read anchor, deletion target + kind=5 deletion, and edit target + kind=1009 edit.
        for ev in [
            event(5, 9, MARMOT_APP_EVENT_KIND_CHAT, vec![], "read anchor"),
            event(10, 9, MARMOT_APP_EVENT_KIND_CHAT, vec![], "secret body"),
            event(
                11,
                9,
                MARMOT_APP_EVENT_KIND_DELETE,
                vec![vec!["e".into(), target_del.clone()]],
                "",
            ),
            event(20, 9, MARMOT_APP_EVENT_KIND_CHAT, vec![], "before edit"),
            event(
                21,
                9,
                cgka_traits::app_event::MARMOT_APP_EVENT_KIND_EDIT,
                vec![vec!["e".into(), target_edit.clone()]],
                "after edit",
            ),
        ] {
            w_app.record_app_event(&ev).unwrap();
        }
        // Make `read_msg` the read marker (so neither target matches the read marker update),
        // simulate stale pre-backfill timeline rows, warm the chat list, and rewind
        // `content_report_backfill` so `backfill_content_reports(1)` processes `del_ev` then `edit_ev`.
        w_app
            .mark_timeline_message_read(&id(98), &group, &read_msg, &|_, _| false)
            .unwrap();
        {
            let conn = writer.lock().unwrap();
            conn.execute(
                "UPDATE message_timeline SET deleted = 0, plaintext = 'stale secret'
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![&group, &target_del],
            )
            .unwrap();
            conn.execute(
                "UPDATE message_timeline SET plaintext = 'stale before edit'
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![&group, &target_edit],
            )
            .unwrap();
            conn.execute(
                "UPDATE content_report_backfill SET after_order = 0, through_order = (SELECT MAX(insert_order) FROM app_events) WHERE singleton = 1",
                [],
            )
            .unwrap();
        }
        w_app
            .refresh_chat_list_row(&id(99), &group, &|_, _| false)
            .unwrap();

        // 1. Historical `kind = 5` deletion backfill (skips modifier-edge insertion).
        let epoch_before_del = obs_app.foreign_app_write_epoch().expect("open epoch");
        let del_updates = w_app.backfill_content_reports(1).unwrap();
        assert_eq!(del_updates.len(), 1);
        assert!(
            w_app
                .timeline_message(&group, &target_del)
                .unwrap()
                .unwrap()
                .deleted
        );
        let epoch_after_del = obs_app.foreign_app_write_epoch().expect("open epoch");
        assert!(
            epoch_after_del > epoch_before_del,
            "kind=5 deletion backfill must advance foreign_app_write_epoch: before={epoch_before_del}, after={epoch_after_del}"
        );

        // 2. Historical `kind = 1009` edit backfill whose `message_modifier_edges`
        //    row already exists (`INSERT OR IGNORE` is a no-op).
        let edit_updates = w_app.backfill_content_reports(1).unwrap();
        assert_eq!(edit_updates.len(), 1);
        assert_eq!(
            w_app
                .timeline_message(&group, &target_edit)
                .unwrap()
                .unwrap()
                .plaintext,
            "after edit"
        );
        let epoch_after_edit = obs_app.foreign_app_write_epoch().expect("open epoch");
        assert!(
            epoch_after_edit > epoch_after_del,
            "existing-edge edit backfill must advance foreign_app_write_epoch: before={epoch_after_del}, after={epoch_after_edit}"
        );
    }

    #[test]
    fn multihop_report_hydration_runs_in_constant_queries_across_lineage() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::cell::Cell;
        thread_local! { static QUERIES: Cell<usize> = const { Cell::new(0) }; }
        fn trace(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(statement, _) = event
                && statement.sql().contains("content_reports")
            {
                QUERIES.with(|count| count.set(count.get() + 1));
            }
        }
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let g1 = id(90);
        let g2 = id(91);
        {
            let conn = store.lock().unwrap();
            for (group, at) in [(&g1, 100i64), (&g2, 200i64)] {
                conn.execute(
                    "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at)
                     VALUES (?1, 'wss://relay.example', '', ?2)",
                    params![group, at],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO app_group_reinit_continuity
                    (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
                 VALUES (?1, ?2, 2, 32, 150)",
                params![&g1, &g2],
            )
            .unwrap();
        }
        let mut g1_target = event(1, 10, 9, Vec::new(), "hop1 target");
        g1_target.group_id_hex = g1.clone();
        record(&app, &g1_target);
        let mut g1_report = event(
            2,
            11,
            1984,
            vec![
                vec!["e".into(), id(1), "spam".into()],
                vec!["p".into(), id(10)],
            ],
            "reported on hop1",
        );
        g1_report.group_id_hex = g1.clone();
        record(&app, &g1_report);

        let mut g2_target = event(3, 10, 9, Vec::new(), "hop2 target");
        g2_target.group_id_hex = g2.clone();
        record(&app, &g2_target);
        let mut g2_report = event(
            4,
            11,
            1984,
            vec![
                vec!["e".into(), id(3), "spam".into()],
                vec!["p".into(), id(10)],
            ],
            "reported on hop2",
        );
        g2_report.group_id_hex = g2.clone();
        record(&app, &g2_report);

        let template_g1 = app.timeline_message(&g2, &id(1)).unwrap().unwrap();
        let template_g2 = app.timeline_message(&g2, &id(3)).unwrap().unwrap();
        let mut messages = Vec::with_capacity(30);
        for n in 0..30usize {
            let mut m = if n % 2 == 0 {
                template_g1.clone()
            } else {
                template_g2.clone()
            };
            m.has_reports = false;
            if n % 3 == 1 {
                m.message_id_hex = id(99);
            } else if n % 3 == 2 {
                m.sender = id(12);
            }
            messages.push(m);
        }

        let mut conn = store.lock().unwrap();
        QUERIES.with(|count| count.set(0));
        conn.trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace))
            .unwrap();
        hydrate(&conn, &mut messages).unwrap();
        conn.trace_v2(
            TraceEventCodes::empty(),
            None::<fn(rusqlite::trace::TraceEvent<'_>)>,
        )
        .unwrap();

        assert_eq!(
            QUERIES.with(Cell::get),
            2,
            "multi-hop hydration must execute O(1) content_reports queries (not per-message N+1)"
        );
        for (n, m) in messages.iter().enumerate() {
            assert_eq!(m.has_reports, n % 3 == 0, "index {n}");
        }
    }
}
