//! Original removal shape and conservative, target-specific legacy holds.
//!
//! An edge is a lossy index, not evidence that a complete removal was valid.
//! UNKNOWN is deliberately not upgraded by replay or by normalized retained tags.
use super::*;

pub(super) fn record(conn: &Connection, event: &StoredAppEvent) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(&event.group_id_hex);
    let group_id_hex = group_id_hex.as_ref();
    if event.kind != MARMOT_APP_EVENT_KIND_REMOVE {
        conn.execute_cached(
            "DELETE FROM content_removal_validation WHERE group_id_hex=?1 AND message_id_hex=?2",
            params![group_id_hex, event.message_id_hex],
        )
        .storage()?;
        return Ok(());
    }
    let retained: bool = conn.query_row_cached(
        "SELECT EXISTS(SELECT 1 FROM content_pruned_controls WHERE group_id_hex=?1 AND message_id_hex=?2)",
        params![group_id_hex, event.message_id_hex], |r| r.get(0),
    ).storage()?;
    if retained {
        return Ok(());
    }
    let target = cgka_traits::reporting::parse_removal(&event.tags, &event.plaintext);
    // Preserve UNKNOWN, including its upgrade-only holds. Neither redelivery nor
    // history import is an original-payload repair operation.
    conn.execute_cached(
        "INSERT INTO content_removal_validation(group_id_hex,message_id_hex,state,target_message_id_hex)
         VALUES (?1,?2,?3,?4) ON CONFLICT(group_id_hex,message_id_hex) DO UPDATE SET
         state=excluded.state,target_message_id_hex=excluded.target_message_id_hex
         WHERE content_removal_validation.state != 0",
        params![group_id_hex, event.message_id_hex, if target.is_some() { 2 } else { 1 }, target],
    ).storage()?;
    Ok(())
}

pub(super) fn targets(
    conn: &Connection,
    group: &str,
    control: Option<&str>,
) -> StorageResult<BTreeMap<String, BTreeSet<String>>> {
    let group = canonical_group_id_hex(group);
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, group.as_ref())?;
    let mut result = BTreeMap::<String, BTreeSet<String>>::new();
    if chain.is_empty() {
        return Ok(result);
    }
    let group_clause = crate::app::reinit_lineage::group_in_clause("v.group_id_hex", chain.len());
    let predicate = if control.is_some() {
        " AND v.message_id_hex=?"
    } else {
        ""
    };
    let sql = format!(
        "SELECT v.message_id_hex,v.target_message_id_hex FROM content_removal_validation v
         WHERE {group_clause} AND v.state=2{predicate}
         UNION ALL
         SELECT v.message_id_hex,h.target_message_id_hex FROM content_removal_validation v
         JOIN content_removal_legacy_holds h ON h.group_id_hex=v.group_id_hex
          AND h.message_id_hex=v.message_id_hex
         WHERE {group_clause} AND v.state=0{predicate}"
    );
    let mut values: Vec<rusqlite::types::Value> =
        Vec::with_capacity(chain.len() * 2 + usize::from(control.is_some()) * 2);
    for _ in 0..2 {
        values.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
        if let Some(control) = control {
            values.push(rusqlite::types::Value::Text(control.to_owned()));
        }
    }
    let mut stmt = conn.prepare_cached(&sql).storage()?;
    let mut rows = stmt.query(params_from_iter(values)).storage()?;
    while let Some(row) = rows.next().storage()? {
        result
            .entry(row.get(0).storage()?)
            .or_default()
            .insert(row.get(1).storage()?);
    }
    Ok(result)
}

pub(super) fn retained_tags(
    conn: &Connection,
    group: &str,
    control: &str,
) -> StorageResult<Vec<Vec<String>>> {
    Ok(targets(conn, group, Some(control))?
        .remove(control)
        .unwrap_or_default()
        .into_iter()
        .map(|target| vec![EVENT_REF_TAG.to_owned(), target])
        .collect())
}

pub(super) fn targeting(
    conn: &Connection,
    group: &str,
    target: &str,
) -> StorageResult<Vec<RawAppEvent>> {
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, group)?;
    if chain.is_empty() {
        return Ok(Vec::new());
    }
    let direct_clause = crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len());
    let hold_clause = crate::app::reinit_lineage::group_in_clause("h.group_id_hex", chain.len());
    let sql = format!(
        "SELECT group_id_hex, message_id_hex FROM content_removal_validation
         WHERE {direct_clause} AND state=2 AND target_message_id_hex=?
         UNION
         SELECT h.group_id_hex, h.message_id_hex FROM content_removal_legacy_holds h
         JOIN content_removal_validation v ON v.group_id_hex=h.group_id_hex AND v.message_id_hex=h.message_id_hex
         WHERE {hold_clause} AND h.target_message_id_hex=? AND v.state=0"
    );
    let mut params: Vec<rusqlite::types::Value> = Vec::with_capacity(chain.len() * 2 + 2);
    for g in &chain {
        params.push(rusqlite::types::Value::Text(g.clone()));
    }
    params.push(rusqlite::types::Value::Text(target.to_owned()));
    for g in &chain {
        params.push(rusqlite::types::Value::Text(g.clone()));
    }
    params.push(rusqlite::types::Value::Text(target.to_owned()));
    let mut stmt = conn.prepare_cached(&sql).storage()?;
    let ids = stmt
        .query_map(params_from_iter(params), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    ids.into_iter()
        .filter_map(
            |(control_group, id)| match raw_app_event_tx(conn, &control_group, &id) {
                Ok(Some(event))
                    if event.kind == MARMOT_APP_EVENT_KIND_REMOVE && !event.invalidated =>
                {
                    Some(Ok(event))
                }
                Ok(_) => None,
                Err(e) => Some(Err(e)),
            },
        )
        .collect()
}
