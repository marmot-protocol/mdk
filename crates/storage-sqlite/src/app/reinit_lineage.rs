//! App-side `app_group_reinit_continuity` queries and head/chain resolution
//! (`marmot-protocol/mdk#3976` PR 2.3b).
//!
//! Pure `Side::App` module: reads only `app_group_reinit_continuity` so
//! `timeline`, `chat_list`, `opening`, and `marmot-app` read/API layers never
//! reach into protocol lineage tables directly.

use crate::SqliteResultExt;
use crate::base::connection::{CachedSql, canonical_group_id_hex};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;

/// Number of `order_class` slots allocated to each hop in a stitched lineage
/// chain (`[hop * 4 .. hop * 4 + 3]`) so per-hop ordering classes (`0..=3`) keep
/// strict chronological monotonicity across `ReInit` epochs.
pub(crate) const REINIT_HOP_ORDER_CLASS_STRIDE: u8 = 4;

/// Base `order_class` offset for `hop_idx` in a stitched lineage chain, saturating
/// cleanly inside `u8` (`<= 252`).
pub(crate) fn hop_class_offset(hop_idx: usize) -> u8 {
    u8::try_from(hop_idx.saturating_mul(usize::from(REINIT_HOP_ORDER_CLASS_STRIDE)))
        .unwrap_or(252)
        .min(252)
}

/// One persisted app-side `G_old -> G_new` continuity edge (`app_group_reinit_continuity`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AppReInitContinuityEdge {
    pub(crate) predecessor_group_id_hex: String,
    pub(crate) successor_group_id_hex: String,
}

pub(crate) fn all_reinit_continuity_edges_tx(
    conn: &Connection,
) -> StorageResult<Vec<AppReInitContinuityEdge>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT predecessor_group_id_hex, successor_group_id_hex
             FROM app_group_reinit_continuity
             ORDER BY stitched_at ASC, predecessor_group_id_hex ASC",
        )
        .storage()?;
    stmt.query_map([], |row| {
        Ok(AppReInitContinuityEdge {
            predecessor_group_id_hex: row.get(0)?,
            successor_group_id_hex: row.get(1)?,
        })
    })
    .storage()?
    .collect::<Result<Vec<_>, _>>()
    .storage()
}

/// Return the `0`-based hop index in `chain` (`[G1, ..., Gk]`) containing
/// `message_id_hex`, checking `message_timeline` first and falling back to
/// `app_events`.
pub(crate) fn read_marker_origin_hop_tx(
    conn: &Connection,
    chain: &[String],
    message_id_hex: &str,
) -> StorageResult<Option<usize>> {
    if chain.len() <= 1 {
        let Some(single) = chain.first() else {
            return Ok(None);
        };
        let exists: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM message_timeline WHERE group_id_hex = ?1 AND message_id_hex = ?2)
                 OR EXISTS(SELECT 1 FROM app_events WHERE group_id_hex = ?1 AND message_id_hex = ?2)",
                params![single, message_id_hex],
                |row| row.get(0),
            )
            .storage()?;
        return Ok(exists.then_some(0));
    }
    let placeholders = crate::in_placeholders(chain.len());
    let mut values: Vec<rusqlite::types::Value> = chain
        .iter()
        .cloned()
        .map(rusqlite::types::Value::Text)
        .collect();
    values.push(rusqlite::types::Value::Text(message_id_hex.to_owned()));
    let timeline_origins = conn
        .prepare_cached(&format!(
            "SELECT group_id_hex FROM message_timeline
             WHERE group_id_hex IN ({placeholders}) AND message_id_hex = ?"
        ))
        .storage()?
        .query_map(rusqlite::params_from_iter(values.iter()), |row| {
            row.get::<_, String>(0)
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    let origins = if timeline_origins.is_empty() {
        conn.prepare_cached(&format!(
            "SELECT group_id_hex FROM app_events
             WHERE group_id_hex IN ({placeholders}) AND message_id_hex = ?"
        ))
        .storage()?
        .query_map(rusqlite::params_from_iter(values.iter()), |row| {
            row.get::<_, String>(0)
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?
    } else {
        timeline_origins
    };
    Ok(origins
        .into_iter()
        .filter_map(|origin| chain.iter().position(|hop| hop == &origin))
        .max())
}

pub(crate) fn continuity_successor_hex_tx(
    conn: &Connection,
    group_id_hex: &str,
) -> StorageResult<Option<String>> {
    conn.query_row_cached(
        "SELECT successor_group_id_hex
         FROM app_group_reinit_continuity
         WHERE predecessor_group_id_hex = ?1",
        params![canonical_group_id_hex(group_id_hex).as_ref()],
        |row| row.get(0),
    )
    .optional()
    .storage()
}

pub(crate) fn continuity_predecessor_hex_tx(
    conn: &Connection,
    group_id_hex: &str,
) -> StorageResult<Option<String>> {
    conn.query_row_cached(
        "SELECT predecessor_group_id_hex
         FROM app_group_reinit_continuity
         WHERE successor_group_id_hex = ?1",
        params![canonical_group_id_hex(group_id_hex).as_ref()],
        |row| row.get(0),
    )
    .optional()
    .storage()
}

pub(crate) fn resolve_reinit_head_hex_tx(
    conn: &Connection,
    group_id_hex: &str,
) -> StorageResult<String> {
    let mut visited = HashSet::new();
    let mut cursor = canonical_group_id_hex(group_id_hex).into_owned();
    visited.insert(cursor.clone());
    let mut advanced = false;
    while let Some(next) = continuity_successor_hex_tx(conn, &cursor)? {
        if !visited.insert(next.clone()) {
            return Err(StorageError::Corruption(
                "cycle detected in app_group_reinit_continuity".into(),
            ));
        }
        cursor = next;
        advanced = true;
    }
    if advanced {
        Ok(cursor)
    } else {
        Ok(group_id_hex.to_owned())
    }
}

/// Return `[G1, G2, ..., Gk]` ordered oldest -> newest for any group in an
/// authenticated `ReInit` continuity chain. Returns `[group_id_hex]` unchanged
/// when no continuity edge references `group_id_hex`.
pub(crate) fn reinit_lineage_chain_hex_tx(
    conn: &Connection,
    group_id_hex: &str,
) -> StorageResult<Vec<String>> {
    let canonical = canonical_group_id_hex(group_id_hex).into_owned();
    let mut prefix = Vec::new();
    let mut visited = HashSet::new();
    visited.insert(canonical.clone());

    let mut cursor = canonical.clone();
    while let Some(prev) = continuity_predecessor_hex_tx(conn, &cursor)? {
        if !visited.insert(prev.clone()) {
            return Err(StorageError::Corruption(
                "cycle detected in app_group_reinit_continuity".into(),
            ));
        }
        prefix.push(prev.clone());
        cursor = prev;
    }

    let mut suffix = Vec::new();
    let mut cursor = canonical.clone();
    while let Some(next) = continuity_successor_hex_tx(conn, &cursor)? {
        if !visited.insert(next.clone()) {
            return Err(StorageError::Corruption(
                "cycle detected in app_group_reinit_continuity".into(),
            ));
        }
        suffix.push(next.clone());
        cursor = next;
    }

    if prefix.is_empty() && suffix.is_empty() {
        return Ok(vec![group_id_hex.to_owned()]);
    }

    prefix.reverse();
    prefix.push(canonical);
    prefix.extend(suffix);
    Ok(prefix)
}

/// Return `[G1, ..., group_id_hex]` walking backward only through predecessors.
pub(crate) fn reinit_predecessors_up_to_hex_tx(
    conn: &Connection,
    group_id_hex: &str,
) -> StorageResult<Vec<String>> {
    let canonical = canonical_group_id_hex(group_id_hex).into_owned();
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    visited.insert(canonical.clone());

    let mut cursor = canonical.clone();
    while let Some(prev) = continuity_predecessor_hex_tx(conn, &cursor)? {
        if !visited.insert(prev.clone()) {
            return Err(StorageError::Corruption(
                "cycle detected in app_group_reinit_continuity".into(),
            ));
        }
        chain.push(prev.clone());
        cursor = prev;
    }
    if chain.is_empty() {
        return Ok(vec![group_id_hex.to_owned()]);
    }
    chain.reverse();
    chain.push(canonical);
    Ok(chain)
}

pub(crate) fn is_superseded_reinit_predecessor_tx(
    conn: &Connection,
    group_id_hex: &str,
) -> StorageResult<bool> {
    conn.query_row_cached(
        "SELECT EXISTS(
            SELECT 1 FROM app_group_reinit_continuity WHERE predecessor_group_id_hex = ?1
         )",
        params![canonical_group_id_hex(group_id_hex).as_ref()],
        |row| row.get(0),
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;

    #[test]
    fn app_reinit_lineage_resolves_multihop_chain_and_head() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g1 = "01".repeat(16);
        let g2 = "02".repeat(16);
        let g3 = "03".repeat(16);
        let other = "09".repeat(16);

        store
            .lock()
            .unwrap()
            .execute_batch(&format!(
                "INSERT INTO app_group_reinit_continuity
                 (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
                 VALUES
                    ('{g1}', '{g2}', 4, 33, 100),
                    ('{g2}', '{g3}', 7, 34, 200);"
            ))
            .unwrap();

        let conn = store.lock().unwrap();
        assert_eq!(
            resolve_reinit_head_hex_tx(&conn, &g1.to_ascii_uppercase()).unwrap(),
            g3
        );
        assert_eq!(resolve_reinit_head_hex_tx(&conn, &g2).unwrap(), g3);
        assert_eq!(resolve_reinit_head_hex_tx(&conn, &g3).unwrap(), g3);
        assert_eq!(resolve_reinit_head_hex_tx(&conn, &other).unwrap(), other);
        assert_eq!(
            reinit_lineage_chain_hex_tx(&conn, &g2).unwrap(),
            vec![g1.clone(), g2.clone(), g3.clone()]
        );
        assert_eq!(
            reinit_lineage_chain_hex_tx(&conn, &other).unwrap(),
            vec![other.clone()]
        );
        assert!(is_superseded_reinit_predecessor_tx(&conn, &g1).unwrap());
        assert!(is_superseded_reinit_predecessor_tx(&conn, &g2).unwrap());
        assert!(!is_superseded_reinit_predecessor_tx(&conn, &g3).unwrap());
        assert!(!is_superseded_reinit_predecessor_tx(&conn, &other).unwrap());
    }
}
