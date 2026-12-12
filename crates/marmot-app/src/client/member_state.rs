//! Applying per-member state (kind 491) on the account worker; see
//! `crate::member_state` for the wire and rules.
use cgka_traits::GroupId;

use super::AppClient;
use crate::member_state::{MemberStateWrite, decode};
use crate::{AppError, AppProjectionUpdate, ChatListUpdateTrigger};

const TRACE_TARGET: &str = "marmot_app::member_state";

impl AppClient {
    /// Hold the write this device is about to send. Its slot changes only
    /// when the publication settles; see [`Self::settle_published_member_state`].
    pub(crate) fn hold_sent_member_state(
        &mut self,
        group_id: &GroupId,
        sender: &str,
        event: &cgka_traits::app_event::MarmotAppEvent,
    ) -> Result<(), AppError> {
        let write = decode(&event.content)?;
        let group_id_hex = hex::encode(group_id.as_slice());
        let hold = || {
            self.app.queue_member_state_write(
                &self.state.label,
                &group_id_hex,
                &event.id,
                sender,
                &write,
            )
        };
        if hold()? {
            return Ok(());
        }
        // Held writes outnumber the sends the group can queue only when some
        // were left behind, by a stop before their send was admitted or a
        // failed discard. They go once nothing in the group can still
        // publish; until then the new write is refused like a send past a
        // full queue, never made room for.
        if self.member_state_sends_settled(group_id)? {
            let retired = self
                .app
                .retire_member_state_writes(&self.state.label, &group_id_hex)?;
            tracing::info!(
                target: TRACE_TARGET,
                method = "hold_sent_member_state",
                retired,
                "retired member state writes whose sends ended",
            );
            if hold()? {
                return Ok(());
            }
        }
        Err(marmot_session::SessionError::from(
            cgka_traits::error::EngineError::QueuedOutboundAtCapacity {
                group_id: group_id.clone(),
            },
        )
        .into())
    }

    /// Refuse a write while any leaf in the group does not advertise
    /// applying member state: that device would show it as a chat row. The
    /// engine checks again when a queued write is encrypted.
    pub(crate) fn require_member_state_support(&self, group_id: &GroupId) -> Result<(), AppError> {
        let blockers = self.runtime.app_component_support_blockers(
            group_id,
            cgka_traits::app_components::MEMBER_STATE_COMPONENT_ID,
        )?;
        if blockers.is_empty() {
            Ok(())
        } else {
            Err(AppError::MemberStateUnsupported)
        }
    }

    /// Whether no send to the group can still publish or settle: nothing is
    /// queued, no fanout is retained (a published one retires only once its
    /// result is projected, which settles its write), and no projection of a
    /// published result is owed.
    fn member_state_sends_settled(&self, group_id: &GroupId) -> Result<bool, AppError> {
        Ok(!self.pending_convergence_groups.contains(group_id)
            && !self.runtime.has_queued_outbound_intents(group_id)?
            && self
                .runtime
                .outbound_fanouts_for_group(group_id)?
                .is_empty())
    }

    /// Forget a held write whose send failed. A held write left behind only
    /// takes a place until the group's sends settle, so a failure to drop it
    /// is logged.
    pub(crate) fn discard_held_member_state(&mut self, group_id: &GroupId, app_event_id: &str) {
        if let Err(error) = self.app.discard_member_state_write(
            &self.state.label,
            &hex::encode(group_id.as_slice()),
            app_event_id,
        ) {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "discard_held_member_state",
                error_kind = error.privacy_safe_kind(),
                "could not drop a refused member state write",
            );
        }
    }

    /// Withdraw the write a losing branch delivered, and restore the sender's
    /// best surviving write.
    pub(crate) fn retract_member_state_source(
        &mut self,
        group_id: &GroupId,
        source_message_id: &cgka_traits::MessageId,
    ) -> Result<(), AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        if self.app.retract_member_state_source(
            &self.state.label,
            &group_id_hex,
            &hex::encode(source_message_id.as_slice()),
        )? {
            self.publish_member_state_chat_list_row(group_id_hex)?;
        }
        Ok(())
    }

    /// Withdraw, once per account open, every write whose delivered message
    /// the engine durably invalidated but whose announcement a stop lost. A
    /// failure is logged; the next open retries it.
    pub(crate) fn reconcile_member_state_withdrawals(&mut self) {
        let sources = match self
            .app
            .account_storage(&self.state.label)
            .and_then(|storage| Ok(storage.app_storage().member_state_invalidated_sources()?))
        {
            Ok(sources) => sources,
            Err(error) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "reconcile_member_state_withdrawals",
                    error_kind = error.privacy_safe_kind(),
                    "could not list invalidated member state writes",
                );
                return;
            }
        };
        for (group_id_hex, source_message_id_hex) in sources {
            match self.app.retract_member_state_source(
                &self.state.label,
                &group_id_hex,
                &source_message_id_hex,
            ) {
                Ok(true) => {
                    self.pending_member_state_rows.insert(group_id_hex);
                }
                Ok(false) => {}
                Err(error) => tracing::warn!(
                    target: TRACE_TARGET,
                    method = "reconcile_member_state_withdrawals",
                    error_kind = error.privacy_safe_kind(),
                    "could not withdraw an invalidated member state write",
                ),
            }
        }
    }

    /// Apply a received write. The slot owner is the authenticated MLS sender,
    /// and only a current member's write counts. Malformed content and a
    /// non-member sender are dropped; they never reach the timeline. A storage
    /// or membership-read failure is returned, as for any other received
    /// message, so the write is not silently lost.
    ///
    /// Convergence settles a ReInit or disband before the app sees the
    /// messages authenticated ahead of it, so the group's tree can already be
    /// gone. A ReInit predecessor's title still shows through its successor,
    /// so its sender is checked against the roster its ReInit tombstone kept
    /// (`retained`, the group record read as the batch projected). A write to a group
    /// that ended any other way, or that this device no longer knows, is
    /// dropped rather than holding the account's receives behind it.
    pub(crate) fn apply_received_member_state(
        &mut self,
        message: &crate::ReceivedMessage,
        retained: Option<&cgka_traits::Group>,
    ) -> Result<(), AppError> {
        let write = match decode(&message.plaintext) {
            Ok(write) => write,
            Err(error) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "apply_received_member_state",
                    error_kind = error.privacy_safe_kind(),
                    "ignoring a malformed member state write",
                );
                return Ok(());
            }
        };
        let is_member = match self.runtime.canonical_group_membership(&message.group_id) {
            Ok(membership) => membership
                .member_leaves
                .iter()
                .any(|leaf| hex::encode(leaf.member.as_slice()) == message.sender),
            Err(error) => {
                let error = AppError::from(error);
                match retained {
                    Some(cgka_traits::Group {
                        reinitialized: Some(tombstone),
                        ..
                    }) => tombstone
                        .former_members
                        .iter()
                        .any(|member| hex::encode(member.id.as_slice()) == message.sender),
                    Some(record) if record.is_terminal() => {
                        self.drop_ended_group_write();
                        return Ok(());
                    }
                    None if !self.skips_quarantined_group_reads(&message.group_id)
                        && matches!(
                            error.as_engine_error(),
                            Some(
                                cgka_traits::error::EngineError::UnknownGroup(_)
                                    | cgka_traits::error::EngineError::Storage(
                                        cgka_traits::storage::StorageError::NotFound,
                                    )
                            )
                        ) =>
                    {
                        self.drop_ended_group_write();
                        return Ok(());
                    }
                    _ => return Err(error),
                }
            }
        };
        if !is_member {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "apply_received_member_state",
                "ignoring a member state write from a non-member",
            );
            return Ok(());
        }
        self.apply_member_state(
            &message.group_id,
            &message.sender,
            &message.source_message_id_hex,
            &write,
        )
    }

    fn drop_ended_group_write(&self) {
        tracing::info!(
            target: TRACE_TARGET,
            method = "apply_received_member_state",
            "dropping a member state write for a chat that has ended",
        );
    }

    fn apply_member_state(
        &mut self,
        group_id: &GroupId,
        member_id_hex: &str,
        source_message_id_hex: &str,
        write: &MemberStateWrite,
    ) -> Result<(), AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        self.app.apply_member_state_message(
            &self.state.label,
            &group_id_hex,
            member_id_hex,
            source_message_id_hex,
            write,
        )?;
        // Published even when the write was superseded: a retry after this
        // publish failed finds the slot already applied, and still owes the
        // host the row.
        self.publish_member_state_chat_list_row(group_id_hex)
    }

    /// Drop, once per open, the slots of groups never stored, such as a
    /// write that shared a batch with a Welcome that did not land. Departed
    /// members keep theirs: the committed roster hides them, and a removal
    /// that loses convergence restores them. Best-effort.
    pub(crate) fn sweep_member_state_rosters(&mut self) {
        let swept = self
            .app
            .account_storage(&self.state.label)
            .and_then(|storage| {
                Ok(storage
                    .app_storage()
                    .delete_member_state_for_unstored_groups()?)
            });
        if let Err(error) = swept {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "sweep_member_state_rosters",
                error_kind = error.privacy_safe_kind(),
                "member state sweep failed; retried on the next open",
            );
        }
    }

    /// Queue a refresh of the chat-list row of a chat whose session title
    /// changed. The row is read when pending projection updates drain; see
    /// [`AppClient::pending_member_state_rows`].
    pub(super) fn publish_member_state_chat_list_row(
        &mut self,
        group_id_hex: String,
    ) -> Result<(), AppError> {
        self.pending_member_state_rows.insert(group_id_hex);
        Ok(())
    }

    /// The chat-list rows of the chats queued by
    /// [`Self::publish_member_state_chat_list_row`], read now. A write to a
    /// ReInit predecessor refreshes the row of its lineage head, the chat the
    /// list shows. A chat whose row cannot be read stays queued for the next
    /// drain. A chat with no row yet, such as one whose Welcome is not stored,
    /// gets none: its row carries the title when it appears.
    pub(super) fn take_member_state_chat_list_rows(&mut self) -> Vec<AppProjectionUpdate> {
        let queued = std::mem::take(&mut self.pending_member_state_rows);
        let heads: std::collections::BTreeSet<String> = queued
            .into_iter()
            .map(|group_id_hex| self.member_state_row_group(group_id_hex))
            .collect();
        let mut updates = Vec::new();
        for group_id_hex in heads {
            match self.app.chat_list_row(&self.state.label, &group_id_hex) {
                Ok(Some(chat_list_row)) => updates.push(AppProjectionUpdate {
                    group_id_hex,
                    timeline_messages: Vec::new(),
                    timeline_changes: Vec::new(),
                    chat_list_row: Some(chat_list_row),
                    chat_list_trigger: ChatListUpdateTrigger::SnapshotRefresh,
                }),
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "take_member_state_chat_list_rows",
                        error_kind = error.privacy_safe_kind(),
                        "member state chat-list row refresh deferred",
                    );
                    self.pending_member_state_rows.insert(group_id_hex);
                }
            }
        }
        updates
    }

    /// The chat whose row shows `group_id_hex`'s titles: its ReInit lineage
    /// head, or the group itself when that cannot be resolved.
    fn member_state_row_group(&self, group_id_hex: String) -> String {
        let Ok(bytes) = hex::decode(&group_id_hex) else {
            return group_id_hex;
        };
        match self.resolve_group_id(&GroupId::new(bytes)) {
            Ok(head) => hex::encode(head.as_slice()),
            Err(_) => group_id_hex,
        }
    }
}
