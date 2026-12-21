//! Bounded, read-only conversation opening over existing timeline/read projections.
use super::*;
use crate::SqliteAppStorage;

/// Account-store/group scoped canonical anchor. Opaque, local, and not a wire cursor.
#[derive(Clone, PartialEq, Eq)]
pub struct ConversationAnchor {
    store_epoch: Vec<u8>,
    group_id_hex: String,
    origin_group_id_hex: String,
    key: OwnedTimelineOrderKey,
}
impl ConversationAnchor {
    pub fn message_id_hex(&self) -> &str {
        &self.key.5
    }
}
#[derive(Clone, Default, PartialEq, Eq)]
pub enum ConversationOpenTarget {
    /// First unread in accepted conversations; otherwise the latest row.
    #[default]
    Automatic,
    Latest,
    /// A missing explicit target is an error, never a silent jump to latest.
    Message(String),
    /// Retain identity, or recover next/previous using its saved canonical key.
    Anchor(ConversationAnchor),
}
#[derive(Clone, PartialEq, Eq)]
pub struct ConversationOpenQuery {
    pub target: ConversationOpenTarget,
    /// Total rows, including the anchor: 1..=200; default 50.
    pub limit: usize,
}
impl Default for ConversationOpenQuery {
    fn default() -> Self {
        Self {
            target: ConversationOpenTarget::Automatic,
            limit: DEFAULT_TIMELINE_LIMIT,
        }
    }
}
/// Re-read a bounded live window around its retained viewport anchor. The runtime
/// owns the anchor token and row budget; clients retain pixel offsets separately.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ConversationWindowQuery {
    pub opening: ConversationOpenQuery,
    /// Desired rows before the anchor. None preserves the centered opening policy.
    /// Must be smaller than the row limit; missing context is filled from the other side.
    /// Latest (including Automatic without a first unread) always selects the tail
    /// and ignores placement. Explicit Message/Anchor targets honor placement.
    pub before_anchor: Option<usize>,
}

/// Raw retained read state. These are not C4 account-attention totals.
/// This narrow projection deliberately avoids `chat_list_row_tx` and its
/// account-wide leave/disband scans. Keep opening bounded when integrating
/// the keyed group/header reads from #1793.
#[derive(Clone, PartialEq, Eq)]
pub struct ConversationOpenReadState {
    pub initialized: bool,
    pub last_read_message_id_hex: Option<String>,
    pub last_read_timeline_at: Option<u64>,
    pub manually_marked_unread: bool,
    pub unread_count: u64,
    pub unread_mention_count: u64,
    pub first_unread_message_id_hex: Option<String>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConversationOpenAnchorOutcome {
    Empty,
    Latest { index: usize },
    FirstUnread { index: usize },
    Message { index: usize },
    Retained { index: usize },
    RecoveredNext { index: usize },
    RecoveredPrevious { index: usize },
}
#[derive(Clone)]
pub struct ConversationOpenSnapshot {
    pub page: TimelinePage,
    pub read_state: ConversationOpenReadState,
    pub pending_confirmation: bool,
    pub anchor: ConversationOpenAnchorOutcome,
    /// One token per returned row, in the same order as `page.messages`.
    pub anchors: Vec<ConversationAnchor>,
}
#[derive(Debug, thiserror::Error)]
pub enum ConversationOpenError {
    #[error("conversation opening limit must be between 1 and 200")]
    InvalidLimit,
    #[error("conversation anchor position must be smaller than the row limit")]
    InvalidAnchorPosition,
    #[error("conversation read projection requires preparation")]
    ReadStateNotReady,
    #[error("conversation anchor belongs to a different account store or group")]
    AnchorScopeMismatch,
    #[error("conversation target message is no longer retained")]
    MessageNotFound,
    #[error(transparent)]
    Storage(#[from] StorageError),
}
impl SqliteAppStorage {
    /// Read opening history and retained read state in one deferred transaction.
    /// No preparation, read acknowledgement, roster load or network work occurs.
    /// A dirty/missing unread projection returns `ReadStateNotReady`; its existing
    /// owner must prepare it before retrying. Nested callers retain their transaction.
    pub fn conversation_open(
        &self,
        group_id_hex: &str,
        query: ConversationOpenQuery,
    ) -> Result<ConversationOpenSnapshot, ConversationOpenError> {
        self.conversation_window(
            group_id_hex,
            ConversationWindowQuery {
                opening: query,
                before_anchor: None,
            },
        )
    }

    /// Reuse opening's canonical ordering, recovery and readiness under one read
    /// transaction. Paging changes placement, never appends an independently read page.
    pub fn conversation_window(
        &self,
        group_id_hex: &str,
        query: ConversationWindowQuery,
    ) -> Result<ConversationOpenSnapshot, ConversationOpenError> {
        validate_window_query(&query)?;
        self.connection.with_deferred_read_only(|conn| {
            opening_tx(conn, group_id_hex, query.opening, query.before_anchor)
        })
    }
}

fn opening_read_state_tx(
    conn: &Connection,
    group: &str,
    chain: &[String],
) -> Result<ConversationOpenReadState, ConversationOpenError> {
    let aligned = crate::app::chat_list::aligned_unread_projection_tx(
        conn,
        group,
        chain,
        crate::app::chat_list::AlignedUnreadCheck {
            require_all_hops_projected: false,
            require_updated_at_monotonic: false,
            require_initialized: false,
        },
    )?
    .ok_or(ConversationOpenError::ReadStateNotReady)?;
    Ok(ConversationOpenReadState {
        initialized: aligned.initialized,
        last_read_message_id_hex: aligned.last_read_message_id_hex,
        last_read_timeline_at: aligned.last_read_timeline_at,
        manually_marked_unread: aligned.manually_marked_unread,
        unread_count: aligned.unread.count,
        unread_mention_count: aligned.unread.mention_count,
        first_unread_message_id_hex: aligned.unread.first_message_id,
    })
}

pub(super) fn opening_tx(
    conn: &Connection,
    group: &str,
    query: ConversationOpenQuery,
    before_anchor: Option<usize>,
) -> Result<ConversationOpenSnapshot, ConversationOpenError> {
    let requested = canonical_group_id_hex(group);
    let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(conn, requested.as_ref())?;
    let group = chain.last().expect("non-empty lineage chain").as_str();
    let pending_confirmation: bool = conn
        .query_row_cached(
            "SELECT pending_confirmation FROM account_groups WHERE group_id_hex = ?1",
            [group],
            |row| row.get(0),
        )
        .optional()
        .storage()?
        .ok_or(StorageError::NotFound)?;
    let store_epoch: Vec<u8> = conn
        .query_row_cached(
            "SELECT store_epoch FROM chat_presentation_meta WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .storage()?;
    if let ConversationOpenTarget::Anchor(anchor) = &query.target
        && (anchor.store_epoch != store_epoch
            || (anchor.group_id_hex != group && !chain.iter().any(|h| h == &anchor.group_id_hex)))
    {
        return Err(ConversationOpenError::AnchorScopeMismatch);
    }
    let read_state = opening_read_state_tx(conn, group, &chain)?;
    let cursor = |id: &str, missing| match timeline_order_cursor_tx(conn, group, Some(&chain), id) {
        Err(StorageError::TimelineCursorExpired) => Err(missing),
        result => result.map_err(ConversationOpenError::from),
    };
    let mut outcome = ConversationOpenAnchorOutcome::Latest { index: 0 };
    let key = match query.target {
        ConversationOpenTarget::Automatic
            if !pending_confirmation && read_state.first_unread_message_id_hex.is_some() =>
        {
            outcome = ConversationOpenAnchorOutcome::FirstUnread { index: 0 };
            let id = read_state
                .first_unread_message_id_hex
                .as_deref()
                .expect("checked above");
            Some(cursor(id, ConversationOpenError::ReadStateNotReady)?)
        }
        ConversationOpenTarget::Automatic | ConversationOpenTarget::Latest => None,
        ConversationOpenTarget::Message(id) => {
            outcome = ConversationOpenAnchorOutcome::Message { index: 0 };
            Some(cursor(&id, ConversationOpenError::MessageNotFound)?)
        }
        ConversationOpenTarget::Anchor(anchor) => {
            match timeline_order_cursor_tx(conn, group, Some(&chain), anchor.message_id_hex()) {
                Ok(key) => {
                    outcome = ConversationOpenAnchorOutcome::Retained { index: 0 };
                    Some(key)
                }
                Err(StorageError::TimelineCursorExpired) => {
                    let anchor_key = match chain
                        .iter()
                        .position(|hop| hop == &anchor.origin_group_id_hex)
                    {
                        Some(hop_index) => {
                            let mut key = anchor.key.clone();
                            key.0 = crate::app::reinit_lineage::hop_class_offset(hop_index)
                                .saturating_add(anchor.key.0);
                            key
                        }
                        None => (0, 0, 0, 0, 0, String::new()),
                    };
                    if let Some(key) = neighbor_key(conn, &chain, &anchor_key, true)? {
                        outcome = ConversationOpenAnchorOutcome::RecoveredNext { index: 0 };
                        Some(key)
                    } else if let Some(key) = neighbor_key(conn, &chain, &anchor_key, false)? {
                        outcome = ConversationOpenAnchorOutcome::RecoveredPrevious { index: 0 };
                        Some(key)
                    } else {
                        None
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
    };
    let page = |key, direction, limit| slice(conn, group, &chain, key, direction, limit);
    let (mut messages, has_more_before, has_more_after, index) = if let Some(key) = key {
        // Keep the requested viewport placement, or center the initial opening.
        // Fill missing context from the other side; hydrate reply previews once.
        let left_limit = 1 + before_anchor.unwrap_or((query.limit - 1) / 2);
        let (mut left, mut more_before) = page(Some(&key), CursorDirection::Before, left_limit)?;
        let (right, more_after) =
            page(Some(&key), CursorDirection::After, query.limit - left.len())?;
        if left.len() + right.len() < query.limit && more_before {
            (left, more_before) = page(
                Some(&key),
                CursorDirection::Before,
                query.limit - right.len(),
            )?;
        }
        let index = left.len() - 1;
        left.extend(right);
        (left, more_before, more_after, index)
    } else {
        let (rows, more) = page(None, CursorDirection::None, query.limit)?;
        let index = rows.len().saturating_sub(1);
        (rows, more, false, index)
    };
    if messages.is_empty() {
        outcome = ConversationOpenAnchorOutcome::Empty;
    } else {
        match &mut outcome {
            ConversationOpenAnchorOutcome::Latest { index: i }
            | ConversationOpenAnchorOutcome::FirstUnread { index: i }
            | ConversationOpenAnchorOutcome::Message { index: i }
            | ConversationOpenAnchorOutcome::Retained { index: i }
            | ConversationOpenAnchorOutcome::RecoveredNext { index: i }
            | ConversationOpenAnchorOutcome::RecoveredPrevious { index: i } => *i = index,
            ConversationOpenAnchorOutcome::Empty => unreachable!(),
        }
    }
    hydrate_timeline_presentation(conn, &mut messages)?;
    let anchors = messages
        .iter()
        .map(|message| {
            let (base_class, primary, phase, at, seq, id) = canonical_timeline_order_key(
                message.source_message_id_hex.as_deref(),
                message.source_epoch,
                message.invalidation_status.as_deref(),
                message.kind,
                message.timeline_at,
                message.timeline_order_seq,
                &message.message_id_hex,
            );
            ConversationAnchor {
                store_epoch: store_epoch.clone(),
                group_id_hex: group.to_owned(),
                origin_group_id_hex: message.group_id_hex.clone(),
                key: (base_class, primary, phase, at, seq, id.to_owned()),
            }
        })
        .collect();
    super::stamp_lineage_head(&mut messages, &chain);
    Ok(ConversationOpenSnapshot {
        page: TimelinePage {
            messages,
            has_more_before,
            has_more_after,
        },
        read_state,
        pending_confirmation,
        anchor: outcome,
        anchors,
    })
}

fn slice(
    conn: &Connection,
    group: &str,
    chain: &[String],
    key: Option<&OwnedTimelineOrderKey>,
    direction: CursorDirection,
    limit: usize,
) -> StorageResult<(Vec<TimelineMessageRecord>, bool)> {
    let query = TimelineMessageQuery {
        group_id_hex: Some(group.to_owned()),
        ..Default::default()
    };
    let pagination = ValidatedPagination {
        direction,
        cursor_order: key.cloned(),
        inclusive: true,
        limit,
        ..Default::default()
    };
    let mut rows =
        select_timeline_rows_tx(conn, &query, &pagination, true, true, Some(chain), None)?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    if direction != CursorDirection::After {
        rows.reverse();
    }
    Ok((rows, more))
}

fn decode_timeline_order_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(u8, i64, u8, i64, i64, String)> {
    Ok((
        row.get::<_, u8>(0)?,
        row.get::<_, i64>(1)?,
        row.get::<_, u8>(2)?,
        row.get::<_, i64>(3)?,
        row.get::<_, i64>(4)?,
        row.get::<_, String>(5)?,
    ))
}

fn neighbor_key(
    conn: &Connection,
    chain: &[String],
    key: &OwnedTimelineOrderKey,
    next: bool,
) -> StorageResult<Option<OwnedTimelineOrderKey>> {
    if chain.len() <= crate::app::reinit_lineage::MAX_DISJOINT_HOP_CHAIN_LEN {
        neighbor_key_hop_by_hop(conn, chain, key, next)
    } else {
        neighbor_key_case_fallback(conn, chain, key, next)
    }
}

fn neighbor_key_hop_by_hop(
    conn: &Connection,
    chain: &[String],
    key: &OwnedTimelineOrderKey,
    next: bool,
) -> StorageResult<Option<OwnedTimelineOrderKey>> {
    // Validate SQLite integer bounds up front so cursors whose hop
    // classification returns `Skip`/`AllRows` cannot bypass validation.
    let _ = crate::u64_to_i64(key.1)?;
    let _ = crate::u64_to_i64(key.3)?;
    let _ = crate::u64_to_i64(key.4)?;
    let op = if next { ">" } else { "<" };
    let order = if next {
        TIMELINE_GROUP_ORDER_BY_ASC
    } else {
        TIMELINE_GROUP_ORDER_BY_DESC
    };
    for step in 0..chain.len() {
        let hop_idx = if next { step } else { chain.len() - 1 - step };
        let hop_group = &chain[hop_idx];
        let local_cursor = if chain.len() == 1 {
            Some(key.clone())
        } else {
            match crate::app::reinit_lineage::hop_cursor_relation(hop_idx, key.0, next) {
                crate::app::reinit_lineage::HopCursorRelation::Skip => continue,
                crate::app::reinit_lineage::HopCursorRelation::AllRows => None,
                crate::app::reinit_lineage::HopCursorRelation::WithinHop { local_class } => {
                    Some((local_class, key.1, key.2, key.3, key.4, key.5.clone()))
                }
            }
        };
        let found = if let Some(ref local_key) = local_cursor {
            let sql = format!(
                "SELECT timeline_order_class, timeline_order_primary, timeline_order_phase, timeline_order_at, timeline_order_seq, message_id_hex
                 FROM visible_message_timeline AS timeline WHERE group_id_hex = ? AND
                 (timeline_order_class, timeline_order_primary, timeline_order_phase, timeline_order_at, timeline_order_seq, message_id_hex) {op} (?, ?, ?, ?, ?, ?)
                 {order} LIMIT 1"
            );
            let mut values = vec![rusqlite::types::Value::Text(hop_group.clone())];
            values.extend(canonical_cursor_params(local_key)?);
            conn.query_row_cached(&sql, params_from_iter(values), decode_timeline_order_row)
                .optional()
                .storage()?
        } else {
            let sql = format!(
                "SELECT timeline_order_class, timeline_order_primary, timeline_order_phase, timeline_order_at, timeline_order_seq, message_id_hex
                 FROM visible_message_timeline AS timeline
                 WHERE group_id_hex = ?1
                 {order} LIMIT 1"
            );
            conn.query_row_cached(&sql, [hop_group.as_str()], decode_timeline_order_row)
                .optional()
                .storage()?
        };
        if let Some((class, primary, phase, at, seq, id)) = found {
            let effective_class = if chain.len() <= 1 {
                class
            } else {
                crate::app::reinit_lineage::hop_class_offset(hop_idx).saturating_add(class)
            };
            return Ok(Some((
                effective_class,
                i64_to_u64(primary)?,
                phase,
                i64_to_u64(at)?,
                i64_to_u64(seq)?,
                id,
            )));
        }
    }
    Ok(None)
}

fn neighbor_key_case_fallback(
    conn: &Connection,
    chain: &[String],
    key: &OwnedTimelineOrderKey,
    next: bool,
) -> StorageResult<Option<OwnedTimelineOrderKey>> {
    let op = if next { ">" } else { "<" };
    let dir = if next { "ASC" } else { "DESC" };
    let mut values = Vec::new();
    let class = |values: &mut Vec<_>| {
        crate::app::reinit_lineage::hop_order_class_expr(
            chain,
            "timeline",
            "timeline_order_class",
            values,
        )
    };
    let select_class = class(&mut values);
    let placeholders = in_placeholders(chain.len());
    values.extend(chain.iter().cloned().map(rusqlite::types::Value::Text));
    let where_class = class(&mut values);
    values.extend(canonical_cursor_params(key)?);
    let order_class = class(&mut values);
    let sql = format!(
        "SELECT {select_class} AS effective_class, timeline.timeline_order_primary, timeline.timeline_order_phase,
                timeline.timeline_order_at, timeline.timeline_order_seq, timeline.message_id_hex
         FROM visible_message_timeline AS timeline
         WHERE timeline.group_id_hex IN ({placeholders})
           AND ({where_class}, timeline.timeline_order_primary, timeline.timeline_order_phase, timeline.timeline_order_at, timeline.timeline_order_seq, timeline.message_id_hex) {op} (?, ?, ?, ?, ?, ?)
         ORDER BY ({order_class}) {dir}, timeline.timeline_order_primary {dir}, timeline.timeline_order_phase {dir},
                  timeline.timeline_order_at {dir}, timeline.timeline_order_seq {dir}, timeline.message_id_hex {dir}
         LIMIT 1"
    );
    let key = conn
        .query_row_cached(&sql, params_from_iter(values), decode_timeline_order_row)
        .optional()
        .storage()?;
    key.map(|(class, primary, phase, at, seq, id)| {
        Ok((
            class,
            i64_to_u64(primary)?,
            phase,
            i64_to_u64(at)?,
            i64_to_u64(seq)?,
            id,
        ))
    })
    .transpose()
}

pub(super) fn validate_window_query(
    query: &ConversationWindowQuery,
) -> Result<(), ConversationOpenError> {
    if !(1..=MAX_TIMELINE_LIMIT).contains(&query.opening.limit) {
        return Err(ConversationOpenError::InvalidLimit);
    }
    if query
        .before_anchor
        .is_some_and(|before| before >= query.opening.limit)
    {
        return Err(ConversationOpenError::InvalidAnchorPosition);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
