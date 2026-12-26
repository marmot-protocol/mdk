//! Atomic bounded navigation plus selected presentation for runtime-owned windows.
use super::pages::{PageQuery, read_page_tx};
use super::query::{ChatListCondition, ChatListViewQuery};
use crate::base::connection::CachedSql;
use crate::{
    ChatListPage, ChatListPageDirection, ChatListPageError, ChatPresentationVersion,
    PresentedChatListSnapshot, PresentedChatRow, SqliteAppStorage, SqliteResultExt,
};
use rusqlite::{Connection, OptionalExtension, ToSql, params, params_from_iter};
use std::collections::HashMap;

/// Internal foundation for a live runtime window; callers never splice old pages.
#[derive(Clone)]
pub struct ChatListWindowQuery {
    pub query: ChatListViewQuery,
    /// 1..=200 retained rows.
    pub limit: usize,
    /// Preferred stable anchor, followed by fallback neighbors, at most 200 keys.
    pub anchors: Vec<String>,
    pub before_anchor: usize,
    /// The read's time (Unix ms). A `Muted` leaf tests mute expiry against it,
    /// and each row's `muted` is evaluated at it, so rows and filter agree.
    pub now_ms: i64,
}

pub struct ChatListWindowRead {
    pub page: ChatListPage,
    pub snapshot: Option<PresentedChatListSnapshot>,
    /// Only these selected values need local preparation. No unrelated backfill barrier.
    pub pending_presentations: Vec<String>,
    pub anchor: Option<String>,
    /// For a query that tests `Muted`: the earliest mute expiry after `now_ms`
    /// among the chats in its view, visible or not. A live window re-reads then,
    /// when such a chat enters or leaves the query's matches.
    pub next_mute_expiry_ms: Option<i64>,
}

struct WindowRowMeta {
    presentation_json: Option<Vec<u8>>,
    dirty: bool,
    row_epoch: Vec<u8>,
    draft_revision: Option<i64>,
    draft_bytes: Option<Vec<u8>>,
}

impl SqliteAppStorage {
    /// Rows, selections, boundaries and anchor choice share one read snapshot. Work is
    /// bounded by the window and retained fallback keys, never account size or history.
    /// Missing legacy base rows report NotFound rather than claiming a complete empty list;
    /// the existing bounded maintenance worker initializes those rows before a retry.
    pub fn read_chat_list_window(
        &self,
        query: ChatListWindowQuery,
    ) -> Result<ChatListWindowRead, ChatListPageError> {
        if !(1..=200).contains(&query.limit)
            || query.anchors.len() > 200
            || query.before_anchor >= query.limit
        {
            return Err(ChatListPageError::InvalidWindowQuery);
        }
        // A malformed query, or one a window may not evaluate (message
        // text), is a typed error, never a readiness wait.
        query.query.validate_for_window()?;
        self.connection.with_deferred_read_only(|conn| {
            let missing_base: bool = conn
                .query_row_cached(
                    "SELECT EXISTS(SELECT 1 FROM chat_presentation_row_work)",
                    [],
                    |r| r.get(0),
                )
                .storage()?;
            if missing_base {
                return Err(cgka_traits::storage::StorageError::NotFound.into());
            }
            if query.query.references_text()
                && !super::query::pending_search_text(conn, query.query.view, 1)
                    .storage()?
                    .is_empty()
            {
                return Err(ChatListPageError::SearchTextNotReady);
            }
            let anchor = choose_anchor(conn, &query)?;
            let mut page = match &anchor {
                Some(anchor) => {
                    let mut before = read_page_tx(
                        conn,
                        PageQuery {
                            query: query.query.clone(),
                            limit: query.before_anchor + 1,
                            direction: ChatListPageDirection::Backward,
                            boundary: None,
                            now_ms: query.now_ms,
                        },
                        Some(anchor),
                    )?;
                    let remaining = query.limit - before.rows.len();
                    if remaining > 0 {
                        let after = read_page_tx(
                            conn,
                            PageQuery {
                                query: query.query.clone(),
                                limit: remaining,
                                direction: ChatListPageDirection::Forward,
                                boundary: before.last.clone(),
                                now_ms: query.now_ms,
                            },
                            None,
                        )?;
                        before.has_more_after = after.has_more_after;
                        if after.last.is_some() {
                            before.last = after.last;
                        }
                        before.rows.extend(after.rows);
                    }
                    before
                }
                None => read_page_tx(
                    conn,
                    PageQuery {
                        query: query.query.clone(),
                        limit: query.limit,
                        direction: ChatListPageDirection::Forward,
                        boundary: None,
                        now_ms: query.now_ms,
                    },
                    None,
                )?,
            };
            // Near the end fill unused capacity from before the window, retaining the anchor.
            // has_more_before excludes empty pages: a boundaryless backward read would
            // otherwise restart from the wrong end of the list.
            if page.rows.len() < query.limit && page.has_more_before {
                let mut before = read_page_tx(
                    conn,
                    PageQuery {
                        query: query.query.clone(),
                        limit: query.limit - page.rows.len(),
                        direction: ChatListPageDirection::Backward,
                        boundary: page.first.clone(),
                        now_ms: query.now_ms,
                    },
                    None,
                )?;
                page.has_more_before = before.has_more_before;
                if before.first.is_some() {
                    page.first = before.first;
                }
                before.rows.extend(page.rows);
                page.rows = before.rows;
            }
            let presentation_version = conn
                .query_row_cached(
                    "SELECT store_epoch, revision FROM chat_presentation_meta WHERE id=1",
                    [],
                    |r| {
                        Ok(ChatPresentationVersion {
                            store_epoch: r.get(0)?,
                            revision: crate::app::chat_presentation::nonnegative(r, 1)?,
                        })
                    },
                )
                .storage()?;
            let mut pending_presentations = Vec::new();
            let mut rows = Vec::with_capacity(page.rows.len());
            if !page.rows.is_empty() {
                let ids: Vec<&str> = page.rows.iter().map(|r| r.group_id_hex.as_str()).collect();
                let ids_json = serde_json::to_string(&ids).map_err(|_| {
                    cgka_traits::storage::StorageError::Serialization(
                        "chat window key encoding failed".into(),
                    )
                })?;
                let mut meta_by_group = HashMap::with_capacity(page.rows.len());
                {
                    let mut statement = conn
                        .prepare_cached(
                            "SELECT r.group_id_hex,
                                    r.presentation_json,
                                    r.presentation_applied_source_revision != r.presentation_source_revision,
                                    r.presentation_row_epoch,
                                    dr.revision,
                                    CASE WHEN r.presentation_json IS NOT NULL AND d.group_id_hex IS NOT NULL
                                         THEN coalesce(substr(CAST(trim(d.content, ?2) AS BLOB), 1, ?3), x'')
                                         ELSE NULL END
                             FROM chat_list_rows r
                             LEFT JOIN message_draft_revisions dr ON dr.group_id_hex = r.group_id_hex
                             LEFT JOIN message_drafts d ON d.group_id_hex = r.group_id_hex
                             WHERE r.group_id_hex IN (SELECT value FROM json_each(?1))",
                        )
                        .storage()?;
                    let mapped = statement
                        .query_map(
                            params![
                                &ids_json,
                                crate::app::chat_presentation::row_contract::DRAFT_WHITE_SPACE,
                                crate::app::chat_presentation::row_contract::CHAT_LIST_DRAFT_PREVIEW_MAX_BYTES,
                            ],
                            |r| {
                                Ok((
                                    r.get::<_, String>(0)?,
                                    WindowRowMeta {
                                        presentation_json: r.get(1)?,
                                        dirty: r.get(2)?,
                                        row_epoch: r.get(3)?,
                                        draft_revision: r.get(4)?,
                                        draft_bytes: r.get(5)?,
                                    },
                                ))
                            },
                        )
                        .storage()?;
                    for entry in mapped {
                        let (group_id_hex, meta) = entry.storage()?;
                        meta_by_group.insert(group_id_hex, meta);
                    }
                }

                let mut ready = Vec::with_capacity(page.rows.len());
                for row in &page.rows {
                    let meta = meta_by_group.remove(&row.group_id_hex).ok_or_else(|| {
                        cgka_traits::storage::StorageError::Backend(
                            "chat window row missing in read snapshot".into(),
                        )
                    })?;
                    if let Some(bytes) = meta.presentation_json {
                        let presentation =
                            crate::app::chat_presentation::decode_retained(&bytes, meta.dirty)?
                                .presentation;
                        ready.push((
                            row,
                            presentation,
                            meta.row_epoch,
                            meta.draft_revision,
                            meta.draft_bytes,
                        ));
                    } else {
                        pending_presentations.push(row.group_id_hex.clone());
                    }
                }

                if !ready.is_empty() {
                    let now_secs = crate::base::codec::unix_now_seconds();
                    let avatar_requests: Vec<_> = ready
                        .iter()
                        .map(|(row, presentation, row_epoch, _, _)| {
                            (
                                row.group_id_hex.as_str(),
                                row_epoch.as_slice(),
                                &presentation.avatar,
                            )
                        })
                        .collect();
                    let avatar_assets =
                        crate::app::avatar_cache::access::chat_target_presentations_batch(
                            conn,
                            &presentation_version.store_epoch,
                            &avatar_requests,
                            now_secs,
                        )?;
                    for ((row, presentation, _, draft_revision, draft_bytes), avatar_asset) in
                        ready.into_iter().zip(avatar_assets)
                    {
                        rows.push(PresentedChatRow {
                            draft_version:
                                crate::app::message_drafts::revisioned::chat_list_version_from_revision(
                                    &row.group_id_hex,
                                    &presentation_version.store_epoch,
                                    draft_revision,
                                ),
                            preview:
                                crate::app::chat_presentation::row_contract::selected_preview_from_draft_bytes_tx(
                                    conn,
                                    row,
                                    draft_bytes,
                                )?,
                            actions: crate::ChatListRowActions::for_row(row),
                            row: row.clone(),
                            presentation,
                            avatar_asset,
                        });
                    }
                }
            }
            let snapshot = pending_presentations
                .is_empty()
                .then_some(PresentedChatListSnapshot {
                    rows,
                    presentation_version,
                });
            let next_mute_expiry_ms = if query.query.references(ChatListCondition::Muted) {
                next_mute_expiry(conn, &query)?
            } else {
                None
            };
            Ok(ChatListWindowRead {
                page,
                snapshot,
                pending_presentations,
                anchor,
                next_mute_expiry_ms,
            })
        })
    }
}
impl SqliteAppStorage {
    /// Up to `limit` chats in `view` whose presentation is pending, the rows a
    /// query with a `Text` leaf waits for. A caller may prepare these and retry.
    pub fn chat_list_pending_search_text(
        &self,
        view: crate::ChatListView,
        limit: usize,
    ) -> cgka_traits::storage::StorageResult<Vec<String>> {
        self.connection.with_deferred_read_only(|conn| {
            super::query::pending_search_text(conn, view, limit).storage()
        })
    }
}

fn choose_anchor(
    conn: &Connection,
    query: &ChatListWindowQuery,
) -> Result<Option<String>, ChatListPageError> {
    let compiled = query
        .query
        .compile(query.now_ms, super::query::QueryScope::Window)?;
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT group_id_hex FROM chat_list_rows WHERE {} AND lower(group_id_hex)=lower(?{})",
            compiled.predicate,
            compiled.params.len() + 1
        ))
        .storage()?;
    for key in &query.anchors {
        let params = compiled
            .params
            .iter()
            .map(|value| value as &dyn ToSql)
            .chain([key as &dyn ToSql]);
        if let Some(key) = stmt
            .query_row(params_from_iter(params), |r| r.get(0))
            .optional()
            .storage()?
        {
            return Ok(Some(key));
        }
    }
    Ok(None)
}

/// Earliest timed mute after the read's time among chats in the query's view.
/// The view bounds which chats could ever match; the filter is not applied, so
/// a spare wake only re-reads an unchanged window. Walks the view's page index
/// with one keyed mute lookup per chat, so cost grows with the view's chats,
/// never with mutes elsewhere in the account or with history.
fn next_mute_expiry(
    conn: &Connection,
    query: &ChatListWindowQuery,
) -> Result<Option<i64>, ChatListPageError> {
    let view = query.query.view;
    let sql = format!(
        "SELECT min((SELECT mute.muted_until_ms FROM chat_notification_settings AS mute
                WHERE mute.group_id_hex = chat_list_rows.group_id_hex
                  AND mute.muted_until_ms > ?1))
         FROM chat_list_rows INDEXED BY {} WHERE {}",
        view.index(),
        view.predicate()
    );
    Ok(conn
        .query_row_cached(&sql, [query.now_ms], |r| r.get(0))
        .storage()?)
}
