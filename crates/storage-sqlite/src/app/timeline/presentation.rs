//! Captured, immutable presentation provenance for one bounded conversation page.
use super::*;
use crate::SqliteAppStorage;
use std::collections::BTreeMap;

const MAX_CONVERSATION_SYSTEM_BYTES: usize = 16 * 1024;

/// Owns the existing page, without a second transcript copy. Private fields
/// bind provenance to the exact immutable rows and account store that were
/// checked. M4 can capture this inside its account transaction and enrich it
/// from directory caches after releasing that transaction.
#[derive(Clone)]
pub struct ConversationPresentationPage {
    page: TimelinePage,
    store_epoch: Vec<u8>,
    system_rows: Vec<bool>,
    original_plaintexts: BTreeMap<usize, String>,
}
impl ConversationPresentationPage {
    pub fn page(&self) -> &TimelinePage {
        &self.page
    }
    pub fn store_epoch(&self) -> &[u8] {
        &self.store_epoch
    }
    /// A borrowed payload, not a second string or a caller-supplied assertion.
    /// Branch invalidation remains on the retained timeline row.
    pub fn authenticated_system_content(&self, index: usize) -> Option<&str> {
        self.system_rows
            .get(index)
            .copied()
            .filter(|v| *v)
            .and_then(|_| self.page.messages.get(index))
            .map(|m| m.plaintext.as_str())
    }
    /// Original `app_events.plaintext` for an edited chat row when retained.
    /// Mirrors `ORIGINAL_PLAINTEXT_SQL` in `chat_list.rs` so mention
    /// classification on prepared conversation rows stays aligned with
    /// `unread_mention_count` across edits.
    pub fn original_plaintext(&self, index: usize) -> Option<&str> {
        self.original_plaintexts.get(&index).map(String::as_str)
    }
}
impl SqliteAppStorage {
    /// Batch-check locally synthesized direction, absent inner source,
    /// exact payload and epoch using one bounded VALUES join.
    /// No roster/history scan, no row-by-row locks and no payload copies.
    /// The caller's transaction, if any, remains caller-owned.
    pub fn conversation_presentation_page(
        &self,
        page: TimelinePage,
    ) -> StorageResult<ConversationPresentationPage> {
        self.connection
            .with_deferred_read_only(|conn| presentation_page_tx(conn, page))
    }
}

pub(super) fn presentation_page_tx(
    conn: &Connection,
    mut page: TimelinePage,
) -> StorageResult<ConversationPresentationPage> {
    if page.messages.len() > MAX_TIMELINE_LIMIT {
        return Err(StorageError::Serialization(
            "conversation page limit exceeded".into(),
        ));
    }
    let canonical_group = page
        .messages
        .first()
        .map(|first| canonical_group_id_hex(&first.group_id_hex).into_owned());
    if let Some(first_group) = canonical_group.as_deref()
        && page
            .messages
            .iter()
            .any(|m| canonical_group_id_hex(&m.group_id_hex) != first_group)
    {
        return Err(StorageError::Serialization(
            "conversation page group mismatch".into(),
        ));
    }
    let mut system_rows = vec![false; page.messages.len()];
    let mut original_plaintexts = BTreeMap::new();
    let store_epoch = conn
        .query_row_cached(
            "SELECT store_epoch FROM chat_presentation_meta WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .storage()?;
    let eligible = page
        .messages
        .iter()
        .enumerate()
        .filter(|(_, m)| {
            m.kind == MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                && m.direction == "system"
                && m.source_message_id_hex.is_none()
                && m.plaintext.len() <= MAX_CONVERSATION_SYSTEM_BYTES
        })
        .map(|(index, m)| Ok((index, m, optional_u64_to_i64(m.source_epoch)?)))
        .collect::<StorageResult<Vec<_>>>()?;
    let edited_chat_rows = page
        .messages
        .iter()
        .enumerate()
        .filter(|(_, m)| {
            m.edit.is_some() && !m.deleted && cgka_traits::is_chat_message(m.kind, &m.tags)
        })
        .collect::<Vec<_>>();
    if (!eligible.is_empty() || !edited_chat_rows.is_empty())
        && let Some(group) = canonical_group.as_ref()
    {
        let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, group)?;
        let stitched = chain.len() > 1;
        let group_match =
            crate::app::reinit_lineage::group_in_clause("a.group_id_hex", chain.len());
        let groups = || chain.iter().map(|hop| hop as &dyn rusqlite::ToSql);
        let available = super::SQLITE_BIND_PARAMETER_CHUNK.saturating_sub(chain.len());
        let authenticated_source = crate::app::group_system::authenticated_system_source_sql!("a");
        for chunk in eligible.chunks((available / 3).max(1)) {
            let values = chunk
                .iter()
                .map(|(index, _, _)| format!("({index}, ?, ?, ?)"))
                .collect::<Vec<_>>()
                .join(",");
            let distinct = if stitched { "DISTINCT" } else { "" };
            let sql = format!(
                "WITH requested(idx, message_id, plaintext, epoch) AS (VALUES {values})
                 SELECT {distinct} requested.idx FROM requested JOIN app_events a
                 ON {group_match} AND a.message_id_hex = requested.message_id
                 WHERE {authenticated_source} AND a.plaintext = requested.plaintext
                   AND a.source_epoch IS requested.epoch"
            );
            let parameters = chunk
                .iter()
                .flat_map(|(_, message, epoch)| {
                    [
                        &message.message_id_hex as &dyn rusqlite::ToSql,
                        &message.plaintext,
                        epoch,
                    ]
                })
                .chain(groups());
            let mut statement = conn.prepare(&sql).storage()?;
            for index in statement
                .query_map(params_from_iter(parameters), |r| r.get::<_, u32>(0))
                .storage()?
            {
                system_rows[index.storage()? as usize] = true;
            }
        }
        let (columns, slots, width, order) = if stitched {
            (
                ", hop_group",
                ", ?",
                2,
                "ORDER BY CASE WHEN a.group_id_hex = requested.hop_group THEN 0 ELSE 1 END, a.insert_order ASC",
            )
        } else {
            ("", "", 1, "")
        };
        for chunk in edited_chat_rows.chunks((available / width).max(1)) {
            let values = chunk
                .iter()
                .map(|(index, _)| format!("({index}, ?{slots})"))
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "WITH requested(idx, message_id{columns}) AS (VALUES {values})
                 SELECT requested.idx, a.plaintext FROM requested JOIN app_events a
                 ON {group_match} AND a.message_id_hex = requested.message_id {order}"
            );
            let mut parameters: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() * width);
            for (_, message) in chunk {
                parameters.push(&message.message_id_hex);
                if stitched {
                    parameters.push(
                        chain
                            .get(message.lineage_hop_index as usize)
                            .unwrap_or(group),
                    );
                }
            }
            let mut statement = conn.prepare(&sql).storage()?;
            for row in statement
                .query_map(
                    params_from_iter(parameters.into_iter().chain(groups())),
                    |r| Ok((r.get::<_, u32>(0)?, r.get::<_, String>(1)?)),
                )
                .storage()?
            {
                let (index, plaintext) = row.storage()?;
                if stitched {
                    original_plaintexts
                        .entry(index as usize)
                        .or_insert(plaintext);
                } else {
                    original_plaintexts.insert(index as usize, plaintext);
                }
            }
        }
    }
    drop(eligible);
    drop(edited_chat_rows);
    // Caller-supplied typed metadata is not evidence. Reconstruct it from the
    // exact payload checked above before making this page immutable.
    for (message, authenticated) in page.messages.iter_mut().zip(&system_rows) {
        message.group_system = crate::app::group_system::projected_group_system(
            message.kind,
            &message.plaintext,
            *authenticated,
            message.deleted,
        );
    }
    Ok(ConversationPresentationPage {
        page,
        store_epoch,
        system_rows,
        original_plaintexts,
    })
}
