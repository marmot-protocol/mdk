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

pub(crate) fn hop_order_class_expr(
    chain: &[String],
    table_alias: &str,
    column_name: &str,
    params: &mut Vec<rusqlite::types::Value>,
) -> String {
    if chain.len() <= 1 {
        return format!("{table_alias}.{column_name}");
    }
    let mut expr = format!("(CASE {table_alias}.group_id_hex");
    for (hop_idx, group_id) in chain.iter().enumerate() {
        let offset = i64::from(hop_class_offset(hop_idx));
        expr.push_str(&format!(" WHEN ? THEN {offset}"));
        params.push(rusqlite::types::Value::Text(group_id.clone()));
    }
    expr.push_str(&format!(" ELSE 0 END + {table_alias}.{column_name})"));
    expr
}

pub(crate) fn hop_order_desc_clause(
    chain: &[String],
    column: &str,
    params: &mut Vec<rusqlite::types::Value>,
) -> String {
    if chain.len() <= 1 {
        return String::new();
    }
    let mut clause = format!("ORDER BY (CASE {column}");
    for (hop_idx, group_id) in chain.iter().enumerate() {
        clause.push_str(&format!(" WHEN ? THEN {hop_idx}"));
        params.push(rusqlite::types::Value::Text(group_id.clone()));
    }
    clause.push_str(" ELSE 0 END) DESC");
    clause
}

pub(crate) fn group_in_clause(column: &str, count: usize) -> String {
    if count <= 1 {
        format!("{column} = ?")
    } else {
        let placeholders = crate::in_placeholders(count);
        format!("{column} IN ({placeholders})")
    }
}

/// One persisted app-side `G_old -> G_new` continuity edge (`app_group_reinit_continuity`).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppReInitContinuityEdge {
    pub predecessor_group_id_hex: String,
    pub successor_group_id_hex: String,
    /// The predecessor's last epoch, as the `ReInit` recorded it.
    pub old_group_epoch: u64,
    /// The successor's ciphersuite.
    pub new_ciphersuite: u16,
}

pub(crate) fn has_any_continuity_tx(conn: &Connection) -> StorageResult<bool> {
    conn.query_row_cached(
        "SELECT EXISTS(SELECT 1 FROM app_group_reinit_continuity)",
        [],
        |row| row.get(0),
    )
    .storage()
}

pub(crate) fn all_reinit_continuity_edges_tx(
    conn: &Connection,
) -> StorageResult<Vec<AppReInitContinuityEdge>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite
             FROM app_group_reinit_continuity
             ORDER BY stitched_at ASC, predecessor_group_id_hex ASC",
        )
        .storage()?;
    stmt.query_map([], |row| {
        let old_group_epoch = u64::try_from(row.get::<_, i64>(2)?).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Integer,
                Box::new(err),
            )
        })?;
        let new_ciphersuite = u16::try_from(row.get::<_, i64>(3)?).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Integer,
                Box::new(err),
            )
        })?;
        Ok(AppReInitContinuityEdge {
            predecessor_group_id_hex: row.get(0)?,
            successor_group_id_hex: row.get(1)?,
            old_group_epoch,
            new_ciphersuite,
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

/// The hop of `group_id_hex`'s `ReInit` lineage chain that holds
/// `message_id_hex`, or the canonical `group_id_hex` when no hop does.
///
/// Attachment rows stay keyed by the hop a message was sent in, while hosts
/// name the stitched chat by its head (or a predecessor), so every
/// message-addressed attachment lookup resolves through this first.
pub(crate) fn message_hop_or_group_hex_tx(
    conn: &Connection,
    group_id_hex: &str,
    message_id_hex: &str,
) -> StorageResult<String> {
    let canonical = canonical_group_id_hex(group_id_hex).into_owned();
    if !has_any_continuity_tx(conn)? {
        return Ok(canonical);
    }
    let chain = reinit_lineage_chain_hex_tx(conn, &canonical)?;
    if chain.len() <= 1 {
        return Ok(canonical);
    }
    Ok(read_marker_origin_hop_tx(conn, &chain, message_id_hex)?
        .and_then(|hop| chain.get(hop).cloned())
        .unwrap_or(canonical))
}

/// A SQL subquery selecting every hop of the `ReInit` lineage chain that
/// contains the canonical group id bound to `param` (itself included), for
/// `column IN {subquery}` filters that must cover a stitched chat.
pub(crate) fn lineage_hops_of_param_sql(param: &str) -> String {
    format!(
        "(WITH RECURSIVE
            lineage_up(g) AS (SELECT {param} UNION SELECT c.predecessor_group_id_hex
                FROM app_group_reinit_continuity c JOIN lineage_up ON c.successor_group_id_hex=lineage_up.g),
            lineage_down(g) AS (SELECT {param} UNION SELECT c.successor_group_id_hex
                FROM app_group_reinit_continuity c JOIN lineage_down ON c.predecessor_group_id_hex=lineage_down.g)
          SELECT g FROM lineage_up UNION SELECT g FROM lineage_down)"
    )
}

/// Common table expressions (for a `WITH RECURSIVE` prefix) defining
/// `reinit_heads(hop, head)`: each stitched predecessor and the head of its
/// chain. Pair with [`lineage_head_sql`].
pub(crate) const REINIT_HEADS_CTES: &str = "reinit_walk(hop, cur) AS (
        SELECT predecessor_group_id_hex, successor_group_id_hex FROM app_group_reinit_continuity
        UNION SELECT w.hop, c.successor_group_id_hex
        FROM reinit_walk w JOIN app_group_reinit_continuity c ON c.predecessor_group_id_hex=w.cur),
    reinit_heads(hop, head) AS (
        SELECT hop, cur FROM reinit_walk WHERE NOT EXISTS(
            SELECT 1 FROM app_group_reinit_continuity n WHERE n.predecessor_group_id_hex=reinit_walk.cur))";

/// The head of `column`'s lineage chain (`column` itself when unstitched),
/// within a query that declares [`REINIT_HEADS_CTES`].
pub(crate) fn lineage_head_sql(column: &str) -> String {
    format!("coalesce((SELECT head FROM reinit_heads WHERE hop={column}), {column})")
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
    let canonical = canonical_group_id_hex(group_id_hex).into_owned();
    if !has_any_continuity_tx(conn)? {
        return Ok(canonical);
    }
    let mut visited = HashSet::new();
    let mut cursor = canonical;
    visited.insert(cursor.clone());
    while let Some(next) = continuity_successor_hex_tx(conn, &cursor)? {
        if !visited.insert(next.clone()) {
            return Err(StorageError::Corruption(
                "cycle detected in app_group_reinit_continuity".into(),
            ));
        }
        cursor = next;
    }
    Ok(cursor)
}

/// Return `[G1, G2, ..., Gk]` ordered oldest -> newest for any group in an
/// authenticated `ReInit` continuity chain. Returns `[canonical_group_id_hex]`
/// when no continuity edge references `group_id_hex`.
pub(crate) fn reinit_lineage_chain_hex_tx(
    conn: &Connection,
    group_id_hex: &str,
) -> StorageResult<Vec<String>> {
    let canonical = canonical_group_id_hex(group_id_hex).into_owned();
    if !has_any_continuity_tx(conn)? {
        return Ok(vec![canonical]);
    }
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
        return Ok(vec![canonical]);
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
    if !has_any_continuity_tx(conn)? {
        return Ok(vec![canonical]);
    }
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
        return Ok(vec![canonical]);
    }
    chain.reverse();
    chain.push(canonical);
    Ok(chain)
}

pub(crate) fn is_superseded_reinit_predecessor_tx(
    conn: &Connection,
    group_id_hex: &str,
) -> StorageResult<bool> {
    if !has_any_continuity_tx(conn)? {
        return Ok(false);
    }
    conn.query_row_cached(
        "SELECT EXISTS(
            SELECT 1 FROM app_group_reinit_continuity WHERE predecessor_group_id_hex = ?1
         )",
        params![canonical_group_id_hex(group_id_hex).as_ref()],
        |row| row.get(0),
    )
    .storage()
}

impl crate::SqliteAppStorage {
    /// Resolve any historical or canonical group id to its active head conversation
    /// id along `app_group_reinit_continuity`. Returns the canonicalized input when unlinked.
    pub fn resolve_reinit_lineage_head_hex(&self, group_id_hex: &str) -> StorageResult<String> {
        self.connection
            .with_deferred_read_only(|conn| resolve_reinit_head_hex_tx(conn, group_id_hex))
    }

    /// Resolve using the RW connection so write paths and worker state never
    /// block behind a concurrent WAL read-only UI snapshot.
    pub fn resolve_reinit_lineage_head_hex_rw(&self, group_id_hex: &str) -> StorageResult<String> {
        let conn = self.connection.lock()?;
        resolve_reinit_head_hex_tx(&conn, group_id_hex)
    }

    /// Return `[G1, G2, ..., Gk]` ordered oldest -> newest containing `group_id_hex`.
    pub fn reinit_lineage_chain_hex(&self, group_id_hex: &str) -> StorageResult<Vec<String>> {
        self.connection
            .with_deferred_read_only(|conn| reinit_lineage_chain_hex_tx(conn, group_id_hex))
    }

    /// Return `[G1, G2, ..., Gk]` ordered oldest -> newest using the RW connection
    /// so write paths and worker state never block behind a WAL read-only snapshot.
    pub fn reinit_lineage_chain_hex_rw(&self, group_id_hex: &str) -> StorageResult<Vec<String>> {
        let conn = self.connection.lock()?;
        reinit_lineage_chain_hex_tx(&conn, group_id_hex)
    }

    /// The hop holding `message_id_hex` in `group_id_hex`'s `ReInit` chain,
    /// or the canonical `group_id_hex` (see [`message_hop_or_group_hex_tx`]).
    pub(crate) fn attachment_message_hop(
        &self,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> StorageResult<String> {
        let conn = self.lock()?;
        message_hop_or_group_hex_tx(&conn, group_id_hex, message_id_hex)
    }

    /// List every stitched continuity edge in `app_group_reinit_continuity`.
    pub fn list_reinit_continuity_edges(&self) -> StorageResult<Vec<AppReInitContinuityEdge>> {
        self.connection
            .with_deferred_read_only(all_reinit_continuity_edges_tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;

    #[test]
    fn app_reinit_lineage_resolves_multihop_chain_and_head() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let g1 = "a1".repeat(16);
        let g2 = "b2".repeat(16);
        let g3 = "c3".repeat(16);
        let other = "a9".repeat(16);
        let other_upper = other.to_ascii_uppercase();
        assert_ne!(other_upper, other);
        assert_ne!(g1.to_ascii_uppercase(), g1);
        assert_ne!(g2.to_ascii_uppercase(), g2);

        {
            let conn = store.lock().unwrap();
            assert_eq!(
                resolve_reinit_head_hex_tx(&conn, &other_upper).unwrap(),
                other
            );
            assert_eq!(
                reinit_lineage_chain_hex_tx(&conn, &other_upper).unwrap(),
                vec![other.clone()]
            );
            assert_eq!(
                reinit_predecessors_up_to_hex_tx(&conn, &other_upper).unwrap(),
                vec![other.clone()]
            );
        }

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
        assert_eq!(
            resolve_reinit_head_hex_tx(&conn, &other_upper).unwrap(),
            other
        );
        assert_eq!(
            reinit_lineage_chain_hex_tx(&conn, &g2.to_ascii_uppercase()).unwrap(),
            vec![g1.clone(), g2.clone(), g3.clone()]
        );
        assert_eq!(
            reinit_lineage_chain_hex_tx(&conn, &other_upper).unwrap(),
            vec![other.clone()]
        );
        assert_eq!(
            reinit_predecessors_up_to_hex_tx(&conn, &other_upper).unwrap(),
            vec![other.clone()]
        );
        assert_eq!(
            reinit_predecessors_up_to_hex_tx(&conn, &g2.to_ascii_uppercase()).unwrap(),
            vec![g1.clone(), g2.clone()]
        );
        assert!(is_superseded_reinit_predecessor_tx(&conn, &g1).unwrap());
        assert!(is_superseded_reinit_predecessor_tx(&conn, &g2).unwrap());
        assert!(!is_superseded_reinit_predecessor_tx(&conn, &g3).unwrap());
        assert!(!is_superseded_reinit_predecessor_tx(&conn, &other_upper).unwrap());
        drop(conn);

        let app = store.app_storage();
        assert_eq!(
            app.resolve_reinit_lineage_head_hex(&g1.to_ascii_uppercase())
                .unwrap(),
            g3
        );
        assert_eq!(
            app.resolve_reinit_lineage_head_hex_rw(&g1.to_ascii_uppercase())
                .unwrap(),
            g3
        );
        assert_eq!(app.resolve_reinit_lineage_head_hex(&other).unwrap(), other);
        assert_eq!(
            app.reinit_lineage_chain_hex(&g2.to_ascii_uppercase())
                .unwrap(),
            vec![g1.clone(), g2.clone(), g3.clone()]
        );
        let edges = app.list_reinit_continuity_edges().unwrap();
        assert_eq!(edges.len(), 2);
        assert_eq!(edges[0].predecessor_group_id_hex, g1);
        assert_eq!(edges[0].successor_group_id_hex, g2);
        assert_eq!(edges[1].predecessor_group_id_hex, g2);
        assert_eq!(edges[1].successor_group_id_hex, g3);
        assert_eq!(
            (edges[0].old_group_epoch, edges[0].new_ciphersuite),
            (4, 33)
        );
        assert_eq!(
            (edges[1].old_group_epoch, edges[1].new_ciphersuite),
            (7, 34)
        );
    }
}
