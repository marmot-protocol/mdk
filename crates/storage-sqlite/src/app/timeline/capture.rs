//! One immutable account read for a conversation window. Engine lifecycle and
//! directory identities have separate owners; neither is guessed by storage.
use super::*;
use crate::SqliteAppStorage;
use crate::{ChatPresentationInput, SelectedMessageDraft};
use cgka_traits::storage::LeaveRequest;

/// Persisted inputs captured together. The timeline has a single owner in
/// `page`; provenance cannot be replaced independently of its rows.
#[derive(Clone)]
pub struct ConversationAccountSnapshot {
    pub page: ConversationPresentationPage,
    pub presentation_input: ChatPresentationInput,
    pub read_state: ConversationOpenReadState,
    pub pending_confirmation: bool,
    pub anchor: ConversationOpenAnchorOutcome,
    pub anchors: Vec<ConversationAnchor>,
    pub draft: SelectedMessageDraft,
    pub archived: bool,
    pub disbanded: bool,
    pub reinitialized: bool,
    pub leave_request_pending: bool,
    /// The outstanding leave is blocked (see `ChatListRow::leave_blocked`).
    pub leave_blocked: bool,
    /// Persisted admin projection; app selection derives the local scalar role.
    pub admin_keys_hex: String,
}

// Deliberately omit identities, content, draft data and image key material.
impl std::fmt::Debug for ConversationAccountSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConversationAccountSnapshot")
            .field("rows", &self.page.page().messages.len())
            .field("anchor", &self.anchor)
            .finish_non_exhaustive()
    }
}

impl SqliteAppStorage {
    /// Read history, provenance, presentation inputs, composer descriptors and
    /// local controls under one deferred read snapshot. No attachment bytes,
    /// full group record, roster, network, preparation or read acknowledgement.
    /// An existing caller-owned transaction remains caller-owned.
    pub fn conversation_account_snapshot(
        &self,
        group: &str,
        query: ConversationWindowQuery,
    ) -> Result<ConversationAccountSnapshot, ConversationOpenError> {
        let group = canonical_group_id_hex(group);
        let group = group.as_ref();
        opening::validate_window_query(&query)?;
        let _ = hex::decode(group)
            .map_err(|_| StorageError::Serialization("invalid conversation group id".into()))?;
        self.connection
            .with_deferred_read_only(|conn| capture_tx(conn, group, query))
    }

    /// Read the conversation account snapshot on the read-only connection,
    /// falling back to one RW transaction on `ReadStateNotReady` that re-checks
    /// readiness first (skipping a rebuild if a concurrent writer already
    /// refreshed the row) and otherwise refreshes and captures atomically in
    /// that same transaction so concurrent ingests cannot re-dirty between them.
    ///
    /// If the repair succeeds but the subsequent capture returns an open error
    /// (for example `MessageNotFound` on a deleted notification target), the
    /// repaired chat-list projection still commits rather than rolling back.
    pub fn conversation_account_snapshot_or_refresh(
        &self,
        local_account_id_hex: &str,
        group: &str,
        query: ConversationWindowQuery,
        mention_classifier: &crate::app::chat_list::MentionClassifier<'_>,
    ) -> Result<ConversationAccountSnapshot, ConversationOpenError> {
        let group = canonical_group_id_hex(group);
        let group = group.as_ref();
        opening::validate_window_query(&query)?;
        let _ = hex::decode(group)
            .map_err(|_| StorageError::Serialization("invalid conversation group id".into()))?;
        match self
            .connection
            .with_deferred_read_only(|conn| capture_tx(conn, group, query.clone()))
        {
            Err(ConversationOpenError::ReadStateNotReady) => {
                let outcome: StorageResult<
                    Result<ConversationAccountSnapshot, ConversationOpenError>,
                > = self.with_immediate_tx(|conn| match capture_tx(conn, group, query.clone()) {
                    Err(ConversationOpenError::ReadStateNotReady) => {
                        crate::app::chat_list::refresh_chat_list_row_tx(
                            conn,
                            local_account_id_hex,
                            group,
                            mention_classifier,
                        )?;
                        Ok(capture_tx(conn, group, query))
                    }
                    result => Ok(result),
                });
                outcome?
            }
            result => result,
        }
    }
}

fn capture_tx(
    conn: &Connection,
    group: &str,
    query: ConversationWindowQuery,
) -> Result<ConversationAccountSnapshot, ConversationOpenError> {
    let head = crate::app::reinit_lineage::resolve_reinit_head_hex_tx(conn, group)?;
    let head_bytes = hex::decode(&head)
        .map_err(|_| StorageError::Serialization("invalid conversation group id".into()))?;
    let opening = opening::opening_tx(conn, &head, query.opening, query.before_anchor)?;
    let presentation_input = crate::app::chat_presentation::presentation_input_tx(conn, &head)?
        .ok_or(StorageError::NotFound)?;
    let draft = crate::app::message_drafts::revisioned::selected_tx(conn, &head)?;
    let (archived, admin_keys_hex, leave_record, disbanded, reinitialized) = conn
        .query_row_cached(
            crate::cross::views::CONVERSATION_GROUP_STATE_SQL,
            params![&head, &head_bytes],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get(3)?,
                    r.get(4)?,
                ))
            },
        )
        .storage()?;
    let leave_request = leave_record
        .map(|record| crate::deserialize::<LeaveRequest>(&record))
        .transpose()?;
    Ok(ConversationAccountSnapshot {
        page: presentation::presentation_page_tx(conn, opening.page)?,
        presentation_input,
        read_state: opening.read_state,
        pending_confirmation: opening.pending_confirmation,
        anchor: opening.anchor,
        anchors: opening.anchors,
        draft,
        archived,
        disbanded,
        reinitialized,
        leave_request_pending: leave_request.is_some(),
        leave_blocked: leave_request.is_some_and(|request| request.blocked.is_some()),
        admin_keys_hex,
    })
}
