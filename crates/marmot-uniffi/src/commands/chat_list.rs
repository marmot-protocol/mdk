//! Durable chat-list and chat read-state commands.

#[cfg(feature = "app-performance-telemetry")]
use std::time::Instant;

use crate::conversions::{
    ChatListRowFfi, ChatNotificationModeFfi, ChatNotificationSettingsFfi, ChatPinStateFfi,
    ExistingDirectConversationFfi, group_id_from_hex,
};
use crate::errors::MarmotKitError;
use crate::{Marmot, optional_message_id_hex};

#[uniffi::export]
impl Marmot {
    /// Local MLS group IDs with an unread message tagged with this account's public key.
    pub fn folder_unread_mentions(
        &self,
        account_ref: String,
    ) -> Result<Vec<String>, MarmotKitError> {
        Ok(self.runtime.folder_unread_mentions(&account_ref)?)
    }

    /// Local MLS group IDs with queued or unpublished sends, regardless of the chat preview.
    pub fn folder_pending_sends(&self, account_ref: String) -> Result<Vec<String>, MarmotKitError> {
        Ok(self.runtime.folder_pending_sends(&account_ref)?)
    }

    /// Durable chat-list rows for fast app launch. Rows include the group
    /// title/avatar, last kind-9 preview, unread count, and read anchors.
    pub fn chat_list(
        &self,
        account_ref: String,
        include_archived: bool,
    ) -> Result<Vec<ChatListRowFfi>, MarmotKitError> {
        let rows = self.runtime.chat_list(&account_ref, include_archived)?;
        let _span = tracing::debug_span!(
            target: "marmot_uniffi::conversion",
            "chat_list_conversion",
            method = "chat_list"
        )
        .entered();
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// Read one hydrated chat-list row for a known group.
    ///
    /// Delegates to the runtime's keyed `chat_list_row` read. A well-formed
    /// group id with no local projection — including a group that belongs to
    /// another account, a group that is not yet projected, or a quarantined
    /// group without a chat-list row — returns `None`. Unknown accounts,
    /// malformed group ids, and storage failures keep the same typed errors as
    /// the other chat-list commands.
    pub fn chat_list_row(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<Option<ChatListRowFfi>, MarmotKitError> {
        let group_id_hex = hex::encode(group_id_from_hex(&group_id_hex)?.as_slice());
        #[cfg(feature = "app-performance-telemetry")]
        let started_at = Instant::now();
        let result = self
            .runtime
            .chat_list_row(&account_ref, &group_id_hex)
            .map(|row| row.map(Into::into))
            .map_err(MarmotKitError::from);
        #[cfg(feature = "app-performance-telemetry")]
        self.runtime
            .record_chat_list_row_read(started_at.elapsed(), result.is_ok());
        result
    }
}

#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Marmot {
    /// Look up the reusable existing direct conversation with `peer_account_id`.
    ///
    /// `peer_account_id` accepts hex or `npub`. The read is keyed by this
    /// account plus that peer and returns at most one typed result. It does
    /// not transfer the complete chat list or require the host to page
    /// membership.
    ///
    /// A match is reusable when it is a Direct conversation (empty name and
    /// roster size 2), the local account is still an active member, lifecycle
    /// is not terminal, the group is not disbanding or leaving, and the
    /// current roster is exactly this account and the peer. Pending invites
    /// and archived rows remain reusable so hosts do not create a duplicate.
    /// When several reusable matches exist, selection follows durable
    /// chat-list activity order.
    ///
    /// Well-formed unknown peers, self lookups, and non-reusable historical
    /// groups return `None`. Malformed peer ids and unknown accounts keep the
    /// same typed errors as the other identity commands. After an account
    /// upgrade that introduces the peer index, this read returns
    /// [`MarmotKitError::DirectConversationIndexNotReady`] until the one-time
    /// backfill finishes; that is retryable and must not be treated as a miss.
    pub async fn existing_direct_conversation(
        &self,
        account_ref: String,
        peer_account_id: String,
    ) -> Result<Option<ExistingDirectConversationFfi>, MarmotKitError> {
        #[cfg(feature = "app-performance-telemetry")]
        let started_at = Instant::now();
        let result = self
            .runtime
            .existing_direct_conversation(&account_ref, &peer_account_id)
            .await
            .map(|found| found.map(Into::into))
            .map_err(MarmotKitError::from);
        #[cfg(feature = "app-performance-telemetry")]
        self.runtime
            .record_existing_direct_conversation_read(started_at.elapsed(), result.is_ok());
        result
    }
}

#[uniffi::export]
impl Marmot {
    /// Establish the unread baseline the first time a user opens a group.
    /// Existing kind-9 history remains read; later remote kind-9 messages count
    /// until marked visible via `mark_timeline_message_read`.
    pub fn initialize_chat_read_state(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<Option<ChatListRowFfi>, MarmotKitError> {
        let group_id_hex = hex::encode(group_id_from_hex(&group_id_hex)?.as_slice());
        Ok(self
            .runtime
            .initialize_chat_read_state(&account_ref, &group_id_hex)?
            .map(Into::into))
    }

    /// Mark a kind-9 timeline message visible/read. Own kind-9 messages can
    /// advance the marker too, which clears any earlier unread messages.
    pub fn mark_timeline_message_read(
        &self,
        account_ref: String,
        group_id_hex: String,
        message_id_hex: String,
    ) -> Result<Option<ChatListRowFfi>, MarmotKitError> {
        let group_id_hex = hex::encode(group_id_from_hex(&group_id_hex)?.as_slice());
        let message_id_hex = optional_message_id_hex(Some(message_id_hex))?.ok_or_else(|| {
            MarmotKitError::InvalidHex {
                details: "message id is required".to_owned(),
            }
        })?;
        Ok(self
            .runtime
            .mark_timeline_message_read(&account_ref, &group_id_hex, &message_id_hex)?
            .map(Into::into))
    }

    /// Set or clear a manual unread reminder without moving the durable
    /// timeline read marker backwards.
    pub fn set_chat_manually_unread(
        &self,
        account_ref: String,
        group_id_hex: String,
        manually_unread: bool,
    ) -> Result<Option<ChatListRowFfi>, MarmotKitError> {
        let group_id_hex = hex::encode(group_id_from_hex(&group_id_hex)?.as_slice());
        Ok(self
            .runtime
            .set_chat_manually_unread(&account_ref, &group_id_hex, manually_unread)?
            .map(Into::into))
    }

    /// Pin or unpin one local chat. Newly pinned chats enter at the top of the
    /// manually ordered pinned section.
    pub fn set_chat_pinned(
        &self,
        account_ref: String,
        group_id_hex: String,
        pinned: bool,
    ) -> Result<ChatPinStateFfi, MarmotKitError> {
        let group_id_hex = hex::encode(group_id_from_hex(&group_id_hex)?.as_slice());
        Ok(self
            .runtime
            .set_chat_pinned(&account_ref, &group_id_hex, pinned)?
            .into())
    }

    /// Atomically replace the order of the current pinned set. The input must
    /// contain every currently pinned group exactly once.
    pub fn set_pinned_chat_order(
        &self,
        account_ref: String,
        ordered_group_ids: Vec<String>,
    ) -> Result<ChatPinStateFfi, MarmotKitError> {
        let ordered_group_ids = ordered_group_ids
            .into_iter()
            .map(|group_id_hex| {
                group_id_from_hex(&group_id_hex).map(|group_id| hex::encode(group_id.as_slice()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(self
            .runtime
            .set_pinned_chat_order(&account_ref, ordered_group_ids)?
            .into())
    }

    /// Read the current MDK timed/indefinite mute state and notification mode
    /// for one chat.
    pub fn chat_notification_settings(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<ChatNotificationSettingsFfi, MarmotKitError> {
        let group_id_hex = hex::encode(group_id_from_hex(&group_id_hex)?.as_slice());
        Ok(self
            .runtime
            .chat_notification_settings(&account_ref, &group_id_hex)?
            .into())
    }

    /// Mute one chat until an absolute Unix epoch millisecond timestamp, or
    /// indefinitely when `muted_until_ms` is `None`. A mute silences direct mentions too.
    pub fn set_chat_muted(
        &self,
        account_ref: String,
        group_id_hex: String,
        muted_until_ms: Option<i64>,
    ) -> Result<ChatNotificationSettingsFfi, MarmotKitError> {
        let group_id_hex = hex::encode(group_id_from_hex(&group_id_hex)?.as_slice());
        Ok(self
            .runtime
            .set_chat_muted(&account_ref, &group_id_hex, muted_until_ms)?
            .into())
    }

    /// Clear either a finite or indefinite MDK chat mute.
    pub fn clear_chat_muted(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<ChatNotificationSettingsFfi, MarmotKitError> {
        let group_id_hex = hex::encode(group_id_from_hex(&group_id_hex)?.as_slice());
        Ok(self
            .runtime
            .clear_chat_muted(&account_ref, &group_id_hex)?
            .into())
    }

    /// Set which messages in one chat should notify. An explicit `All` is kept,
    /// so a later ReInit cannot bring back an earlier chat's mode. The mute is
    /// left unchanged. MDK applies the mode when it builds notification
    /// updates, so an unmuted `DirectMentionsOnly` chat yields only direct mentions.
    pub fn set_chat_notification_mode(
        &self,
        account_ref: String,
        group_id_hex: String,
        mode: ChatNotificationModeFfi,
    ) -> Result<ChatNotificationSettingsFfi, MarmotKitError> {
        let group_id_hex = hex::encode(group_id_from_hex(&group_id_hex)?.as_slice());
        Ok(self
            .runtime
            .set_chat_notification_mode(&account_ref, &group_id_hex, mode.into())?
            .into())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use cgka_traits::TransportEndpoint;
    use marmot_app::{AccountSetupReadiness, AccountSetupRequest, MarmotApp, MarmotAppRuntime};
    use nostr_sdk::local_relay::MockRelay;

    use super::*;
    use crate::{ChatListSubscriptionUpdateFfi, ChatListUpdateTriggerFfi};

    async fn wait_for_network_ready(runtime: &MarmotAppRuntime, account_ref: &str) {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if runtime.account_setup_readiness(account_ref).unwrap()
                    == AccountSetupReadiness::NetworkReady
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("generated identity must become network-ready");
    }

    fn reusable_direct_conversation_winner(
        left: &ChatListRowFfi,
        right: &ChatListRowFfi,
    ) -> String {
        if left.activity_sort_at > right.activity_sort_at
            || (left.activity_sort_at == right.activity_sort_at
                && left.group_id_hex < right.group_id_hex)
        {
            left.group_id_hex.clone()
        } else {
            right.group_id_hex.clone()
        }
    }

    fn assert_created_chat_list_rows_equal(left: &ChatListRowFfi, right: &ChatListRowFfi) {
        assert_eq!(left.group_id_hex, right.group_id_hex);
        assert_eq!(left.pinned, right.pinned);
        assert_eq!(left.pinned_position, right.pinned_position);
        assert_eq!(left.archived, right.archived);
        assert_eq!(left.pending_confirmation, right.pending_confirmation);
        assert_eq!(
            std::mem::discriminant(&left.lifecycle_state),
            std::mem::discriminant(&right.lifecycle_state)
        );
        assert_eq!(left.disbanding, right.disbanding);
        assert!(left.disband_request.is_none() && right.disband_request.is_none());
        assert_eq!(left.title, right.title);
        assert_eq!(left.group_name, right.group_name);
        assert_eq!(left.avatar_url, right.avatar_url);
        assert!(left.avatar.is_none() && right.avatar.is_none());
        assert!(left.last_message.is_none() && right.last_message.is_none());
        assert_eq!(left.unread_count, right.unread_count);
        assert_eq!(left.has_unread, right.has_unread);
        assert_eq!(left.manually_marked_unread, right.manually_marked_unread);
        assert_eq!(left.unread_mention_count, right.unread_mention_count);
        assert_eq!(left.unread_mention, right.unread_mention);
        assert_eq!(
            left.first_unread_message_id_hex,
            right.first_unread_message_id_hex
        );
        assert_eq!(
            left.last_read_message_id_hex,
            right.last_read_message_id_hex
        );
        assert_eq!(left.last_read_timeline_at, right.last_read_timeline_at);
        assert_eq!(left.conversation_created_at, right.conversation_created_at);
        assert_eq!(left.activity_sort_at, right.activity_sort_at);
        // The first query can rebuild the projection and advance its
        // maintenance stamp. Every content field must still match the create
        // response, and the later query must not move the stamp backwards.
        assert!(right.updated_at >= left.updated_at);
        assert_eq!(
            std::mem::discriminant(&left.self_membership),
            std::mem::discriminant(&right.self_membership)
        );
        assert_eq!(
            std::mem::discriminant(&left.conversation_kind),
            std::mem::discriminant(&right.conversation_kind)
        );
        assert_eq!(left.muted, right.muted);
        assert_eq!(left.muted_until_ms, right.muted_until_ms);
        assert_eq!(left.leave_request_pending, right.leave_request_pending);
        assert_eq!(left.leave_requested_at_ms, right.leave_requested_at_ms);
    }

    #[test]
    fn chat_pins_round_trip_across_runtime_and_ffi() {
        let test_thread = std::thread::Builder::new()
            .name("ffi-chat-pin-runtime-round-trip".to_owned())
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let test_runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                test_runtime.block_on(chat_pins_round_trip_body());
            })
            .unwrap();
        test_thread.join().unwrap();
    }

    async fn chat_pins_round_trip_body() {
        let relay = MockRelay::run().await.expect("start mock relay");
        let relay_url = relay.url().await.to_string();
        let root = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relays(root.path(), vec![relay_url.clone()]);
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };
        let endpoint = TransportEndpoint(relay_url.clone());
        let account = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create identity");
        let account_ref = account.account.account_id_hex;
        wait_for_network_ready(&kit.runtime, &account_ref).await;
        let first = kit
            .create_group(
                account_ref.clone(),
                "First pin".to_owned(),
                Vec::new(),
                None,
            )
            .await
            .expect("create first group")
            .group_id_hex
            .expect("selected members create a group");
        let second = kit
            .create_group(
                account_ref.clone(),
                "Second pin".to_owned(),
                Vec::new(),
                None,
            )
            .await
            .expect("create second group")
            .group_id_hex
            .expect("selected members create a group");

        let isolated_endpoint = TransportEndpoint(relay_url);
        let isolated_account = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![isolated_endpoint.clone()],
                bootstrap_relays: vec![isolated_endpoint],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create isolated identity");
        let isolated_account_ref = isolated_account.account.account_id_hex;
        wait_for_network_ready(&kit.runtime, &isolated_account_ref).await;
        let isolated_group = kit
            .create_group(
                isolated_account_ref.clone(),
                "Isolated pin".to_owned(),
                Vec::new(),
                None,
            )
            .await
            .expect("create isolated group")
            .group_id_hex
            .expect("selected members create a group");
        let isolated_state = kit
            .set_chat_pinned(isolated_account_ref.clone(), isolated_group.clone(), true)
            .expect("pin isolated group");
        assert_eq!(
            isolated_state.ordered_group_ids,
            vec![isolated_group.clone()]
        );

        // The compatibility stream has its own receiver and must not be mixed
        // with next_update on the typed subscription below.
        let legacy = kit
            .subscribe_chat_list(account_ref.clone(), false)
            .await
            .expect("subscribe legacy chat list");
        assert_eq!(legacy.snapshot().len(), 2);
        let subscription = kit
            .subscribe_chat_list(account_ref.clone(), false)
            .await
            .expect("subscribe chat list");
        assert_eq!(subscription.snapshot().len(), 2);

        let state = kit
            .set_chat_pinned(account_ref.clone(), first.clone(), true)
            .expect("pin first");
        assert_eq!(state.ordered_group_ids, vec![first.clone()]);
        let update = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            subscription.next_update(),
        )
        .await
        .expect("pin snapshot timeout")
        .expect("pin snapshot");
        assert!(matches!(
            update,
            ChatListSubscriptionUpdateFfi::Snapshot {
                trigger: ChatListUpdateTriggerFfi::PinOrderChanged,
                rows,
            } if rows.first().is_some_and(|row| {
                row.group_id_hex == first
                    && row.pinned
                    && row.pinned_position == Some(0)
            })
        ));

        for (id, pinned, position) in [
            (first.clone(), true, Some(0)),
            (second.clone(), false, None),
        ] {
            let row = tokio::time::timeout(std::time::Duration::from_secs(5), legacy.next())
                .await
                .expect("legacy snapshot row arrives")
                .expect("legacy receiver remains open");
            assert_eq!(
                (row.group_id_hex, row.pinned, row.pinned_position),
                (id, pinned, position)
            );
        }

        let state = kit
            .set_chat_pinned(account_ref.clone(), second.clone(), true)
            .expect("pin second");
        assert_eq!(state.ordered_group_ids, vec![second.clone(), first.clone()]);
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            subscription.next_update(),
        )
        .await
        .expect("second pin snapshot timeout")
        .expect("second pin snapshot");
        for (id, position) in [(second.clone(), 0), (first.clone(), 1)] {
            let row = tokio::time::timeout(std::time::Duration::from_secs(5), legacy.next())
                .await
                .expect("legacy reordered row arrives")
                .expect("legacy receiver remains open");
            assert_eq!(
                (row.group_id_hex, row.pinned, row.pinned_position),
                (id, true, Some(position))
            );
        }

        let state = kit
            .set_chat_pinned(account_ref.clone(), second.clone(), false)
            .expect("unpin second");
        assert_eq!(state.ordered_group_ids, vec![first.clone()]);
        let update = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            subscription.next_update(),
        )
        .await
        .expect("unpin snapshot timeout")
        .expect("unpin snapshot");
        assert!(matches!(
            update,
            ChatListSubscriptionUpdateFfi::Snapshot {
                trigger: ChatListUpdateTriggerFfi::PinOrderChanged,
                rows,
            } if rows.first().is_some_and(|row| {
                row.group_id_hex == first
                    && row.pinned
                    && row.pinned_position == Some(0)
            }) && rows.iter().any(|row| {
                row.group_id_hex == second
                    && !row.pinned
                    && row.pinned_position.is_none()
            })
        ));

        let state = kit
            .set_chat_pinned(account_ref.clone(), second.clone(), true)
            .expect("re-pin second");
        assert_eq!(state.ordered_group_ids, vec![second.clone(), first.clone()]);
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            subscription.next_update(),
        )
        .await
        .expect("re-pin snapshot timeout")
        .expect("re-pin snapshot");

        let state = kit
            .set_pinned_chat_order(account_ref.clone(), vec![first.clone(), second.clone()])
            .expect("reorder pins");
        assert_eq!(state.ordered_group_ids, vec![first.clone(), second.clone()]);
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            subscription.next_update(),
        )
        .await
        .expect("reorder snapshot timeout")
        .expect("reorder snapshot");

        let invalid = kit
            .set_pinned_chat_order(account_ref.clone(), vec![first.clone()])
            .expect_err("partial pinned order must be rejected");
        assert!(matches!(invalid, MarmotKitError::InvalidChatPin { .. }));

        kit.set_group_archived(account_ref.clone(), first.clone(), true)
            .await
            .expect("archive pinned chat");
        let update = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            subscription.next_update(),
        )
        .await
        .expect("archive snapshot timeout")
        .expect("archive snapshot");
        assert!(matches!(
            update,
            ChatListSubscriptionUpdateFfi::Snapshot {
                trigger: ChatListUpdateTriggerFfi::ArchiveChanged,
                rows,
            } if rows.iter().all(|row| row.group_id_hex != first)
                && rows.first().is_some_and(|row| {
                    row.group_id_hex == second
                        && row.pinned
                        && row.pinned_position == Some(0)
                })
        ));

        // Observe the real receiver's wake before polling the inline receive.
        // Disabling cooperative self-wakes leaves channel/shutdown as wake
        // sources; runtime shutdown is deliberately later than both contrasts.
        struct ReceiveWake(tokio::sync::Notify);
        impl std::task::Wake for ReceiveWake {
            fn wake(self: Arc<Self>) {
                self.0.notify_one();
            }
        }
        fn stays_pending<F: std::future::Future>(
            next: std::pin::Pin<&mut F>,
            wake: &Arc<ReceiveWake>,
            reason: &str,
        ) {
            let waker = std::task::Waker::from(wake.clone());
            let mut context = std::task::Context::from_waker(&waker);
            assert!(next.poll(&mut context).is_pending(), "{reason}");
        }
        let empty_legacy = kit
            .subscribe_chat_list(account_ref.clone(), false)
            .await
            .unwrap();
        assert_eq!(empty_legacy.snapshot().len(), 1);
        let empty_typed = kit
            .subscribe_chat_list(account_ref.clone(), false)
            .await
            .unwrap();
        assert_eq!(empty_typed.snapshot().len(), 1);
        let wake = Arc::new(ReceiveWake(tokio::sync::Notify::new()));
        let next = tokio::task::unconstrained(empty_legacy.next());
        tokio::pin!(next);
        stays_pending(next.as_mut(), &wake, "the legacy receiver starts idle");
        kit.set_group_archived(account_ref.clone(), second.clone(), true)
            .await
            .unwrap();
        let empty =
            tokio::time::timeout(std::time::Duration::from_secs(5), empty_typed.next_update())
                .await
                .unwrap()
                .unwrap();
        assert!(
            matches!(empty, ChatListSubscriptionUpdateFfi::Snapshot { rows, .. } if rows.is_empty())
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), wake.0.notified())
            .await
            .expect("native empty snapshot must wake the inline legacy receiver");
        stays_pending(
            next.as_mut(),
            &wake,
            "an empty replacement must not terminate the legacy stream",
        );
        kit.set_group_archived(account_ref.clone(), second.clone(), false)
            .await
            .unwrap();
        let row = tokio::time::timeout(std::time::Duration::from_secs(5), next)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.group_id_hex, second);
        assert!(!row.archived);

        kit.set_group_archived(account_ref.clone(), first.clone(), false)
            .await
            .unwrap();
        let removal_legacy = kit
            .subscribe_chat_list(account_ref.clone(), false)
            .await
            .unwrap();
        assert_eq!(removal_legacy.snapshot().len(), 2);
        let removal_typed = kit
            .subscribe_chat_list(account_ref.clone(), false)
            .await
            .unwrap();
        assert_eq!(removal_typed.snapshot().len(), 2);
        let wake = Arc::new(ReceiveWake(tokio::sync::Notify::new()));
        let next = tokio::task::unconstrained(removal_legacy.next());
        tokio::pin!(next);
        stays_pending(
            next.as_mut(),
            &wake,
            "the removal legacy receiver starts idle",
        );
        assert!(
            kit.forget_group_local(account_ref.clone(), first.clone())
                .await
                .unwrap()
        );
        let removed = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            removal_typed.next_update(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            matches!(removed, ChatListSubscriptionUpdateFfi::RemoveRow { group_id_hex, .. } if group_id_hex == first)
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), wake.0.notified())
            .await
            .expect("native removal must wake the inline legacy receiver");
        stays_pending(
            next.as_mut(),
            &wake,
            "a removal-only update must not terminate the legacy stream",
        );
        kit.set_chat_manually_unread(account_ref.clone(), second.clone(), true)
            .unwrap()
            .unwrap();
        let row = tokio::time::timeout(std::time::Duration::from_secs(5), next)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.group_id_hex, second);
        assert!(row.manually_marked_unread);

        kit.runtime.shutdown().await;
    }

    #[test]
    fn chat_list_row_matches_full_list_and_stays_independent_of_chat_count() {
        // These sizes exercise returned rows and account isolation. A single
        // recorded sample proves instrumentation cardinality, not query cost.
        let test_thread = std::thread::Builder::new()
            .name("ffi-chat-list-row-round-trip".to_owned())
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let test_runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                test_runtime.block_on(chat_list_row_round_trip_body());
            })
            .unwrap();
        test_thread.join().unwrap();
    }

    async fn chat_list_row_round_trip_body() {
        let relay = MockRelay::run().await.expect("start mock relay");
        let relay_url = relay.url().await.to_string();
        let root = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relays(root.path(), vec![relay_url.clone()]);
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };
        let endpoint = TransportEndpoint(relay_url.clone());
        let account = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create identity");
        let account_ref = account.account.account_id_hex;
        wait_for_network_ready(&kit.runtime, &account_ref).await;

        let isolated_endpoint = TransportEndpoint(relay_url);
        let isolated_account = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![isolated_endpoint.clone()],
                bootstrap_relays: vec![isolated_endpoint],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create isolated identity");
        let isolated_account_ref = isolated_account.account.account_id_hex;
        wait_for_network_ready(&kit.runtime, &isolated_account_ref).await;
        let isolated_group = kit
            .create_group(
                isolated_account_ref.clone(),
                "Isolated row".to_owned(),
                Vec::new(),
                None,
            )
            .await
            .expect("create isolated group")
            .group_id_hex
            .expect("selected members create a group");

        let detailed = kit
            .create_group_detailed(account_ref.clone(), "Detailed".to_owned(), Vec::new(), None)
            .await
            .expect("create detailed group")
            .created
            .expect("selected members create a group");
        let queried_detailed = kit
            .chat_list_row(account_ref.clone(), detailed.group_id_hex.clone())
            .expect("query detailed group")
            .expect("detailed group row");
        assert_created_chat_list_rows_equal(&detailed.chat_list_row, &queried_detailed);

        let mut group_ids = vec![detailed.group_id_hex];
        for title in ["Alpha", "Beta", "Gamma", "Delta"] {
            group_ids.push(
                kit.create_group(account_ref.clone(), title.to_owned(), Vec::new(), None)
                    .await
                    .expect("create group")
                    .group_id_hex
                    .expect("selected members create a group"),
            );
        }
        let target = group_ids[2].clone();

        kit.set_group_archived(account_ref.clone(), group_ids[0].clone(), true)
            .await
            .expect("archive first chat");

        let missing = kit
            .chat_list_row(account_ref.clone(), "00aa".into())
            .expect("well-formed unknown group is a missing row, not an error");
        assert!(missing.is_none());

        let isolated_from_other_account = kit
            .chat_list_row(account_ref.clone(), isolated_group.clone())
            .expect("foreign group is account-isolated");
        assert!(isolated_from_other_account.is_none());

        let archived = kit
            .chat_list_row(account_ref.clone(), group_ids[0].clone())
            .expect("archived row remains readable")
            .expect("archived projection exists");
        assert_eq!(archived.group_id_hex, group_ids[0]);
        assert!(archived.archived);
        let visible_list = kit
            .chat_list(account_ref.clone(), false)
            .expect("visible chat list");
        assert!(
            visible_list
                .iter()
                .all(|row| row.group_id_hex != group_ids[0])
        );

        #[cfg(feature = "app-performance-telemetry")]
        let before = kit.app_performance_snapshot();
        let row = kit
            .chat_list_row(account_ref.clone(), target.clone())
            .expect("read target row")
            .expect("target projection exists");
        #[cfg(feature = "app-performance-telemetry")]
        {
            let after = kit.app_performance_snapshot();
            assert_eq!(
                after.chat_list_row_read.attempts - before.chat_list_row_read.attempts,
                1,
                "single-row read must record one sample regardless of chat count"
            );
            assert_eq!(
                after.chat_list_row_read.successes,
                before.chat_list_row_read.successes + 1
            );
        }

        let full_list = kit
            .chat_list(account_ref.clone(), true)
            .expect("full chat list");
        let expected = full_list
            .iter()
            .find(|candidate| candidate.group_id_hex == target)
            .expect("target exists in full list");
        assert_eq!(row.group_id_hex, expected.group_id_hex);
        assert_eq!(row.title, expected.title);
        assert_eq!(row.archived, expected.archived);
        assert_eq!(row.unread_count, expected.unread_count);
        assert_eq!(row.has_unread, expected.has_unread);
        assert_eq!(row.pinned, expected.pinned);
        assert_eq!(
            format!("{:?}", row.self_membership),
            format!("{:?}", expected.self_membership)
        );
        assert_eq!(
            format!("{:?}", row.conversation_kind),
            format!("{:?}", expected.conversation_kind)
        );
        assert_eq!(row.lifecycle_state, expected.lifecycle_state);
        assert_eq!(row.activity_sort_at, expected.activity_sort_at);

        kit.shutdown_and_close()
            .await
            .expect("close store after row reads");
        let closed = kit
            .chat_list_row(account_ref, target)
            .expect_err("closed storage must fail deterministically");
        assert!(matches!(closed, MarmotKitError::StorageClosed { .. }));
    }

    #[test]
    fn existing_direct_conversation_lookup_is_keyed_and_independent_of_unrelated_chats() {
        // This owner pins account/peer selection and durable row ordering.
        // Sample cardinality is not a query-complexity proof; the storage
        // direct_conversation_candidate_rows_are_keyed_by_peer owner checks indexing.
        let test_thread = std::thread::Builder::new()
            .name("ffi-existing-direct-conversation".to_owned())
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let test_runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                test_runtime.block_on(existing_direct_conversation_lookup_body());
            })
            .unwrap();
        test_thread.join().unwrap();
    }

    async fn existing_direct_conversation_lookup_body() {
        let relay = MockRelay::run().await.expect("start mock relay");
        let relay_url = relay.url().await.to_string();
        let root = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relays(root.path(), vec![relay_url.clone()]);
        let runtime = app.runtime();
        let kit = Marmot { app, runtime };
        let endpoint = TransportEndpoint(relay_url.clone());
        let account = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint.clone()],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create identity");
        let account_ref = account.account.account_id_hex.clone();
        let account_label = account.account.label.clone();
        wait_for_network_ready(&kit.runtime, &account_ref).await;
        let peer = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint.clone()],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create peer identity");
        let peer_ref = peer.account.account_id_hex;
        wait_for_network_ready(&kit.runtime, &peer_ref).await;
        let isolated = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint.clone()],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create isolated identity");
        let isolated_ref = isolated.account.account_id_hex;
        wait_for_network_ready(&kit.runtime, &isolated_ref).await;

        for title in ["Alpha", "Beta", "Gamma"] {
            kit.create_group(account_ref.clone(), title.to_owned(), Vec::new(), None)
                .await
                .expect("create unrelated group")
                .group_id_hex
                .expect("selected members create a group");
        }

        let unknown_peer = "dd".repeat(32);
        let missing = kit
            .existing_direct_conversation(account_ref.clone(), unknown_peer)
            .await
            .expect("unknown peer is a miss, not an error");
        assert!(missing.is_none());

        let self_lookup = kit
            .existing_direct_conversation(account_ref.clone(), account_ref.clone())
            .await
            .expect("self lookup is a miss");
        assert!(self_lookup.is_none());

        let malformed = kit
            .existing_direct_conversation(account_ref.clone(), "not-a-key".into())
            .await
            .expect_err("malformed peer id is a typed identity error");
        assert!(matches!(malformed, MarmotKitError::InvalidIdentity { .. }));

        let unknown_account = kit
            .existing_direct_conversation("missing-account".into(), peer_ref.clone())
            .await
            .expect_err("unknown account is typed");
        assert!(matches!(
            unknown_account,
            MarmotKitError::UnknownAccount { .. }
        ));

        let first = kit
            .create_group(
                account_ref.clone(),
                String::new(),
                vec![peer_ref.clone()],
                None,
            )
            .await
            .expect("create first direct conversation")
            .group_id_hex
            .expect("selected members create a group");
        let second = kit
            .create_group(
                account_ref.clone(),
                String::new(),
                vec![peer_ref.clone()],
                None,
            )
            .await
            .expect("create duplicate historical direct conversation")
            .group_id_hex
            .expect("selected members create a group");
        kit.send_text(account_ref.clone(), second.clone(), "later".into())
            .await
            .expect("bump activity on the newer duplicate");
        kit.set_chat_pinned(account_ref.clone(), first.clone(), true)
            .expect("pin older duplicate; pin must not win reuse");
        let first_row = kit
            .chat_list_row(account_ref.clone(), first.clone())
            .expect("read first duplicate row")
            .expect("first projection exists");
        let second_row = kit
            .chat_list_row(account_ref.clone(), second.clone())
            .expect("read second duplicate row")
            .expect("second projection exists");
        let expected_group_id = reusable_direct_conversation_winner(&first_row, &second_row);

        for _ in 0..3 {
            let other_peer = kit
                .runtime
                .create_identity(AccountSetupRequest {
                    default_relays: vec![endpoint.clone()],
                    bootstrap_relays: vec![endpoint.clone()],
                    publish_missing_relay_lists: true,
                    publish_initial_key_package: true,
                    ..AccountSetupRequest::default()
                })
                .await
                .expect("create other-peer identity");
            wait_for_network_ready(&kit.runtime, &other_peer.account.account_id_hex).await;
            kit.create_group(
                account_ref.clone(),
                String::new(),
                vec![other_peer.account.account_id_hex],
                None,
            )
            .await
            .expect("create other-peer direct conversation")
            .group_id_hex
            .expect("selected members create a group");
        }

        let candidates = kit
            .app
            .direct_conversation_candidates(&account_label, &peer_ref)
            .expect("peer-keyed candidates");
        assert_eq!(
            candidates.len(),
            2,
            "candidate work must stay bounded by this peer's DMs, not other-peer DMs"
        );

        let isolated_from_other_account = kit
            .existing_direct_conversation(isolated_ref, peer_ref.clone())
            .await
            .expect("foreign account is isolated");
        assert!(isolated_from_other_account.is_none());

        let peer_npub = kit
            .normalize_member_ref(peer_ref.clone())
            .expect("peer npub")
            .npub;
        #[cfg(feature = "app-performance-telemetry")]
        let before = kit.app_performance_snapshot();
        let found = kit
            .existing_direct_conversation(account_ref.clone(), peer_npub)
            .await
            .expect("lookup existing direct")
            .expect("reusable direct exists");
        #[cfg(feature = "app-performance-telemetry")]
        {
            let after = kit.app_performance_snapshot();
            assert_eq!(
                after.existing_direct_conversation_read.attempts
                    - before.existing_direct_conversation_read.attempts,
                1,
                "lookup must record one sample regardless of unrelated chat count"
            );
            assert_eq!(
                after.existing_direct_conversation_read.successes,
                before.existing_direct_conversation_read.successes + 1
            );
        }
        assert!(found.reusable);
        assert_eq!(
            found.group_id_hex, expected_group_id,
            "reuse must follow stored activity_sort_at DESC, then group_id_hex ASC, not pin order"
        );
        assert!(matches!(
            found.self_membership,
            crate::conversions::SelfMembershipFfi::Member
        ));
        let row = kit
            .chat_list_row(account_ref.clone(), found.group_id_hex.clone())
            .expect("read selected row")
            .expect("selected projection exists");
        assert!(matches!(
            row.conversation_kind,
            crate::ChatConversationKindFfi::Direct
        ));
        assert_eq!(row.activity_sort_at, found.activity_sort_at);

        kit.shutdown_and_close()
            .await
            .expect("close store after lookup");
        let closed = kit
            .existing_direct_conversation(account_ref, peer_ref)
            .await
            .expect_err("closed storage must fail deterministically");
        assert!(matches!(closed, MarmotKitError::StorageClosed { .. }));
    }
}
