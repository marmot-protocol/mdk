//! Account-private block policy and NIP-51 synchronization.
use crate::{AppError, MarmotApp};
use cgka_traits::{TransportEndpoint, TransportEndpointFailureKind};
use futures::{StreamExt, stream};
use nostr::prelude::{EventBuilder, FinalizeEventAsync, Kind, PublicKey, Tag, Timestamp};
use nostr_directory::BlockListSink;
use nostr_directory::error::{DirectoryError, blocking_directory_task};
use std::sync::Arc;
use storage_sqlite::{PendingBlockPublication, StoredBlockList};
use transport_nostr::DirectoryEventQuery;
use transport_nostr_peeler::{EventVersion, NostrTransportEvent, SdkSigner};

use nostr_directory::MUTE_LIST_KIND;
pub use storage_sqlite::{BlockListSnapshot, BlockedUser};

impl MarmotApp {
    /// Fetch and reconcile every local account's block list; the directory
    /// sync worker runs this through [`BlockListSink`].
    pub(crate) async fn reconcile_block_lists(&self) {
        let app = self.clone();
        // Install live subscriptions first. Reconcile accounts concurrently with a
        // fixed bound so one slow account does not serialize every other account's
        // startup/reconnect, and report failures without exposing identities.
        let app_for_accounts = app.clone();
        let accounts = match blocking_directory_task(move || {
            Ok(app_for_accounts
                .account_home()
                .accounts()
                .map_err(AppError::from)?)
        })
        .await
        {
            Ok(accounts) => accounts,
            Err(_) => {
                tracing::warn!(target: "marmot_app::user_blocks", method = "reconcile_block_lists", "block list account enumeration failed");
                return;
            }
        };
        let failures = stream::iter(accounts.into_iter().map(|account| {
            let app = app.clone();
            async move {
                let lock = app.block_update_lock(&account.label).await;
                let _guard = lock.lock().await;
                app.fetch_block_list(&account.label).await.is_err()
            }
        }))
        .buffer_unordered(4)
        .fold(0usize, |count, failed| async move {
            count + usize::from(failed)
        })
        .await;
        if failures != 0 {
            tracing::warn!(target: "marmot_app::user_blocks", method = "reconcile_block_lists", failed_account_count = failures, "block list reconciliation incomplete");
        }
    }

    pub(crate) async fn block_update_lock(&self, label: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.account_context(label).block_list_edit.clone()
    }

    pub(crate) fn block_list_endpoints(&self, account_id: &str) -> Vec<TransportEndpoint> {
        let relays = self
            .directory()
            .account_relay_list_status_for_account_id(account_id)
            .map(|s| s.nip65.relays)
            .unwrap_or_default();
        if relays.is_empty() {
            self.directory().directory_source_relays(&[])
        } else {
            relays.into_iter().map(TransportEndpoint).collect()
        }
    }

    pub(crate) async fn ingest_block_list_event(
        &self,
        event: NostrTransportEvent,
    ) -> Result<(), AppError> {
        let Some(account) = self
            .inner
            .account_home
            .accounts()?
            .into_iter()
            .find(|a| a.account_id_hex == event.pubkey)
        else {
            return Ok(());
        };
        let lock = self.block_update_lock(&account.label).await;
        let _guard = lock.lock().await;
        self.adopt_block_event(&account.label, &event).await?;
        self.reconcile_block_pending(&account.label)?;
        Ok(())
    }

    async fn adopt_block_event(
        &self,
        label: &str,
        event: &NostrTransportEvent,
    ) -> Result<(), AppError> {
        let account = self.inner.account_home.account(label)?;
        if event.kind != MUTE_LIST_KIND
            || event.pubkey != account.account_id_hex
            || event.to_verified_nostr_event().is_err()
        {
            return Err(AppError::BlockListUnavailable);
        }
        if event.created_at > crate::unix_now_seconds().saturating_add(300) {
            return Err(AppError::BlockListUnavailable);
        }
        let storage = self.account_storage(label)?.app_storage();
        let current = storage.stored_block_list()?;
        if !event_is_newer(event, &current) {
            return Ok(());
        }
        let signer = self.account_signer_for_summary(&account)?.as_nostr_signer();
        let own = PublicKey::from_hex(&account.account_id_hex)
            .map_err(|_| AppError::BlockListUnavailable)?;
        let private_tags = async {
            if event.content.is_empty() {
                return Ok(Vec::new());
            }
            let plaintext = match signer.nip44_decrypt(&own, &event.content).await {
                Ok(text) => text,
                Err(_) => signer
                    .nip04_decrypt(&own, &event.content)
                    .await
                    .map_err(|_| AppError::BlockListUnavailable)?,
            };
            serde_json::from_str::<Vec<Vec<String>>>(&plaintext)
                .map_err(|_| AppError::BlockListUnavailable)
        }
        .await;
        let private_tags = match private_tags {
            Ok(tags) => tags,
            Err(error) => {
                storage.record_unreadable_block_list(&event.id, event.created_at)?;
                return Err(error);
            }
        };
        let list = StoredBlockList {
            event_id: event.id.clone(),
            event_created_at: event.created_at,
            public_tags: event.tags.clone(),
            private_tags,
        };
        let entries = block_entries(&list, &account.account_id_hex);
        // The atomic replacement rebuilds every chat projection. Keep that
        // potentially large synchronous transaction off the Tokio executor.
        let local_account_id = account.account_id_hex.clone();
        let app = self.clone();
        let commit = self
            .timeline_read_policy(label)
            .block_commit
            .clone()
            .lock_owned()
            .await;
        let label = label.to_owned();
        crate::blocking_app_task(move || {
            // A cache reopen can replace the connection without replacing the
            // database. The on-disk epoch survives only the former.
            let store_epoch = storage.chat_presentation_version()?.store_epoch;
            let changed = storage.adopt_block_list(
                &list,
                &entries,
                crate::notifications::unix_now_ms(),
                &local_account_id,
                &Self::chat_list_mention_classifier(&local_account_id),
            )?;
            if changed {
                // Wakes readers of the same database even if their connection
                // was reopened while this commit was pending.
                app.inner.block_list_updates.send_modify(|revisions| {
                    let revision = revisions.entry(store_epoch).or_default();
                    *revision = revision.wrapping_add(1);
                });
            }
            drop(commit);
            if changed {
                // An unblock releases avatar work the claim skipped while the
                // account was blocked (mdk#4230); wake the pass to claim it.
                app.inner.presentation_signals.wake_account(&label);
                // The invalidation still runs if the async caller is cancelled.
                if let Ok(version) = storage.chat_presentation_version() {
                    let _ = app.inner.presentation_signals.updates.send(
                        crate::chat_presentation::signals::PresentationInvalidation {
                            account_label: label,
                            version,
                        },
                    );
                }
            }
            Ok(())
        })
        .await?;
        Ok(())
    }

    fn reconcile_block_pending(&self, label: &str) -> Result<(), AppError> {
        let storage = self.account_storage(label)?.app_storage();
        if let Some(pending) = storage.pending_block_publication()? {
            let event: NostrTransportEvent = serde_json::from_str(&pending.event_json)
                .map_err(|_| AppError::BlockListUnavailable)?;
            if !event_is_newer(&event, &storage.stored_block_list()?) {
                storage.clear_block_publication()?;
            }
        }
        Ok(())
    }

    pub(crate) async fn fetch_block_list(&self, label: &str) -> Result<(), AppError> {
        let account = self.inner.account_home.account(label)?;
        let outcome = self
            .inner
            .relay_plane
            .fetch_directory_events_with_completion(
                self.block_list_endpoints(&account.account_id_hex),
                vec![DirectoryEventQuery::new(
                    MUTE_LIST_KIND,
                    vec![account.account_id_hex.clone()],
                    // One replaceable event is expected; leave room to prove EOSE was not truncated.
                    2,
                )],
            )
            .await
            .map_err(|_| AppError::BlockListUnavailable)?;
        if !outcome.complete {
            return Err(AppError::BlockListUnavailable);
        }
        let newest = outcome
            .records
            .into_iter()
            .map(|r| r.event)
            .filter(|e| e.kind == MUTE_LIST_KIND && e.pubkey == account.account_id_hex)
            .max_by(|a, b| a.version().cmp(&b.version()));
        if let Some(event) = newest {
            self.adopt_block_event(label, &event).await?;
        }
        if self
            .account_storage(label)?
            .app_storage()
            .block_list_has_unreadable_replacement()?
        {
            return Err(AppError::BlockListUnavailable);
        }
        self.reconcile_block_pending(label)
    }

    pub(crate) async fn set_user_blocked(
        &self,
        label: &str,
        target: &str,
        blocked: bool,
    ) -> Result<(), AppError> {
        let target = crate::parse_account_id_hex(target)?;
        let account = self.inner.account_home.account(label)?;
        if target == account.account_id_hex {
            return Ok(());
        }
        let lock = self.block_update_lock(label).await;
        let _guard = lock.lock().await;
        let storage = self.account_storage(label)?.app_storage();
        if storage.pending_block_publication()?.is_none()
            && storage.is_user_blocked(&target)? == blocked
        {
            return Ok(());
        }
        self.fetch_block_list(label).await?;
        let list = storage.stored_block_list()?;
        let pending = storage.pending_block_publication()?;
        let retrying_uncertain = pending.is_some();
        let event = if let Some(pending) = pending {
            if pending.target != target || pending.blocked != blocked {
                return Err(AppError::BlockPublicationUncertain);
            }
            serde_json::from_str::<NostrTransportEvent>(&pending.event_json)
                .map_err(|_| AppError::BlockListUnavailable)?
        } else {
            if storage.is_user_blocked(&target)? == blocked {
                return Ok(());
            }
            let mut public = list.public_tags;
            let mut private = list.private_tags;
            let is_target = |tag: &Vec<String>| {
                tag.first().is_some_and(|t| t == "p")
                    && tag
                        .get(1)
                        .and_then(|p| PublicKey::parse(p).ok())
                        .is_some_and(|p| p.to_hex() == target)
            };
            public.retain(|tag| !is_target(tag));
            private.retain(|tag| !is_target(tag));
            if blocked {
                private.push(vec!["p".into(), target.clone()]);
            }
            let signer = self.account_signer_for_summary(&account)?.as_nostr_signer();
            let own = PublicKey::from_hex(&account.account_id_hex)
                .map_err(|_| AppError::BlockListUnavailable)?;
            let content = if private.is_empty() {
                String::new()
            } else {
                signer
                    .nip44_encrypt(&own, &serde_json::to_string(&private)?)
                    .await
                    .map_err(|_| AppError::BlockListUnavailable)?
            };
            let tags = public
                .into_iter()
                .map(Tag::parse)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| AppError::BlockListUnavailable)?;
            let now = crate::unix_now_seconds();
            let at = crate::next_version_at(now, list.event_created_at);
            if at > now.saturating_add(300) {
                return Err(AppError::BlockListUnavailable);
            }
            let signed = EventBuilder::new(Kind::from(MUTE_LIST_KIND as u16), content)
                .tags(tags)
                .custom_created_at(Timestamp::from_secs(at))
                .finalize_async(&SdkSigner(signer.clone()))
                .await
                .map_err(|_| AppError::BlockListUnavailable)?;
            let event = NostrTransportEvent::from_nostr_event(&signed)
                .map_err(|_| AppError::BlockListUnavailable)?;
            storage.stage_block_publication(&PendingBlockPublication {
                target,
                blocked,
                event_json: serde_json::to_string(&event)?,
            })?;
            event
        };
        let signer = self.account_signer_for_summary(&account)?.as_nostr_signer();
        let endpoints = self.outbox_endpoints(
            &account.account_id_hex,
            self.block_list_endpoints(&account.account_id_hex),
        );
        let result = self
            .publish_replaceable_event(&account.account_id_hex, signer, &endpoints, &event)
            .await;
        match result {
            Ok(outcome) if !outcome.accepted.is_empty() => {
                self.adopt_block_event(label, &event)
                    .await
                    .map_err(|_| AppError::BlockPublicationUncertain)?;
                storage
                    .clear_block_publication()
                    .map_err(|_| AppError::BlockPublicationUncertain)?;
                Ok(())
            }
            other => {
                let failures = match &other {
                    Ok(outcome) => outcome.failed.as_slice(),
                    Err(error) => error.publish_endpoint_failures(),
                };
                let definite = !failures.is_empty()
                    && failures
                        .iter()
                        .all(|f| f.kind != TransportEndpointFailureKind::PossiblyExposed);
                if definite && !retrying_uncertain {
                    storage.clear_block_publication()?;
                    // Every relay refused it for size: typed (mdk#2334). A
                    // retry keeps its uncertainty below, since the earlier
                    // attempt may have reached a relay.
                    Err(match &other {
                        Err(error) => AppError::account_publish_failure(error, || {
                            AppError::BlockListUnavailable
                        }),
                        Ok(_) => AppError::BlockListUnavailable,
                    })
                } else {
                    Err(AppError::BlockPublicationUncertain)
                }
            }
        }
    }
}

fn event_is_newer(event: &NostrTransportEvent, current: &StoredBlockList) -> bool {
    current.event_id.is_empty()
        || event.version() > EventVersion::new(current.event_created_at, &current.event_id)
}
fn block_entries(list: &StoredBlockList, own: &str) -> Vec<(String, bool)> {
    list.public_tags
        .iter()
        .map(|t| (t, false))
        .chain(list.private_tags.iter().map(|t| (t, true)))
        .filter_map(|(tag, private)| {
            if tag.first().is_none_or(|t| t != "p") {
                return None;
            }
            let key = PublicKey::parse(tag.get(1)?).ok()?.to_hex();
            (key != own).then_some((key, private))
        })
        .collect()
}

/// The directory sync worker hands live mute-list events and reconcile passes
/// back to the app, which owns block lists.
impl BlockListSink for MarmotApp {
    fn adopt_block_list_event(
        &self,
        event: NostrTransportEvent,
    ) -> impl std::future::Future<Output = Result<(), DirectoryError>> + Send + 'static {
        let app = self.clone();
        async move { Ok(app.ingest_block_list_event(event).await?) }
    }

    fn reconcile_block_lists(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let app = self.clone();
        async move { MarmotApp::reconcile_block_lists(&app).await }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::prelude::FinalizeEvent;
    use transport_nostr_peeler::MarmotNostrSigner;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn user_blocks_pending_commit_updates_timeline_after_store_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relays(dir.path(), vec![]);
        app.account_home().create_account("alice").unwrap();
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let target = nostr::prelude::Keys::generate().public_key().to_hex();
        let event = EventBuilder::new(Kind::MuteList, "")
            .tags([Tag::parse(["p", target.as_str()]).unwrap()])
            .finalize(&keys)
            .unwrap();
        let event = NostrTransportEvent::from_nostr_event(&event).unwrap();

        let commit = app
            .timeline_read_policy("alice")
            .block_commit
            .clone()
            .lock_owned()
            .await;
        let mut adopt = std::pin::pin!(app.adopt_block_event("alice", &event));
        assert!(futures::poll!(&mut adopt).is_pending());
        app.drop_account_caches("alice");

        let runtime = app.runtime();
        let mut timeline = runtime
            .subscribe_timeline_messages("alice", crate::TimelineMessageQuery::default())
            .await
            .unwrap();
        drop(commit);
        adopt.await.unwrap();
        assert!(runtime.is_user_blocked("alice", &target).unwrap());
        assert!(matches!(
            tokio::time::timeout(std::time::Duration::from_secs(5), timeline.recv()).await,
            Ok(Some(crate::RuntimeTimelineMessageUpdate::Page { .. }))
        ));
        runtime.shutdown().await;
    }
    /// A failed read neither ends the stream nor loses the change it was for.
    #[tokio::test(start_paused = true)]
    async fn a_block_list_stream_outlives_a_failed_read() {
        const WAIT: std::time::Duration = std::time::Duration::from_secs(5);
        let dir = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relays(dir.path(), vec![]);
        app.account_home().create_account("alice").unwrap();
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let target = nostr::prelude::Keys::generate().public_key().to_hex();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_blocked_users("alice").unwrap();
        let event = EventBuilder::new(Kind::MuteList, "")
            .tags([Tag::parse(["p", target.as_str()]).unwrap()])
            .finalize(&keys)
            .unwrap();
        app.ingest_block_list_event(NostrTransportEvent::from_nostr_event(&event).unwrap())
            .await
            .unwrap();

        // A table of the same name hides the stored list.
        let storage = app.account_storage("alice").unwrap();
        storage
            .execute_batch_for_test("CREATE TEMP TABLE user_block_list (hidden)")
            .unwrap();
        // The first caller gives up. The second is still waiting when the list
        // can be read again.
        assert!(
            tokio::time::timeout(WAIT, subscription.recv())
                .await
                .is_err(),
            "the stream stays open"
        );
        {
            let mut next = std::pin::pin!(subscription.recv());
            assert!(tokio::time::timeout(WAIT, &mut next).await.is_err());
            storage
                .execute_batch_for_test("DROP TABLE temp.user_block_list")
                .unwrap();
            let update = tokio::time::timeout(WAIT, next).await.unwrap().unwrap();
            assert_eq!(update.users[0].public_key, target);
        }

        runtime.accounts().remove_account("alice").await.unwrap();
        app.account_home().create_account("alice").unwrap();
        app.inner.block_list_updates.send_modify(|_| {});
        let ended = tokio::time::timeout(WAIT, subscription.recv()).await;
        assert!(
            ended.unwrap().is_none(),
            "a removed account ends it, whoever has its label now"
        );
    }
    #[tokio::test(start_paused = true)]
    async fn user_blocks_private_legacy_interop_and_unreadable_event_preserves_state() {
        let dir = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relays(dir.path(), vec![]);
        let account = app.account_home().create_account("alice").unwrap();
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let target = nostr::prelude::Keys::generate().public_key().to_hex();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_blocked_users("alice").unwrap();
        assert!(subscription.snapshot.users.is_empty());
        for (offset, legacy) in [(0, true), (1, false)] {
            let private = serde_json::to_string(&vec![
                vec!["p", target.as_str()],
                vec!["word", "preserve me"],
            ])
            .unwrap();
            let content = if legacy {
                keys.nip04_encrypt(&keys.public_key(), &private)
                    .await
                    .unwrap()
            } else {
                keys.nip44_encrypt(&keys.public_key(), &private)
                    .await
                    .unwrap()
            };
            let event = EventBuilder::new(Kind::MuteList, content)
                .custom_created_at(Timestamp::from_secs(crate::unix_now_seconds() + offset))
                .finalize(&keys)
                .unwrap();
            app.ingest_block_list_event(NostrTransportEvent::from_nostr_event(&event).unwrap())
                .await
                .unwrap();
            let update =
                tokio::time::timeout(std::time::Duration::from_secs(1), subscription.recv())
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(update.users[0].public_key, target);
            assert!(update.users[0].is_private);
            assert!(runtime.is_user_blocked("alice", &target).unwrap());
        }
        let before = app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .block_list_snapshot()
            .unwrap();
        let unreadable = EventBuilder::new(Kind::MuteList, "not ciphertext")
            .custom_created_at(Timestamp::from_secs(crate::unix_now_seconds() + 3))
            .finalize(&keys)
            .unwrap();
        assert!(
            app.ingest_block_list_event(
                NostrTransportEvent::from_nostr_event(&unreadable).unwrap()
            )
            .await
            .is_err()
        );
        assert_eq!(
            app.account_storage("alice")
                .unwrap()
                .app_storage()
                .block_list_snapshot()
                .unwrap(),
            before
        );
        assert_eq!(
            app.account_storage("alice")
                .unwrap()
                .app_storage()
                .stored_block_list()
                .unwrap()
                .private_tags[1],
            ["word", "preserve me"]
        );
        runtime
            .block_user("alice", &account.account_id_hex)
            .await
            .unwrap();
        assert!(runtime.is_user_blocked("alice", "bad key").is_err());
        runtime.shutdown().await;
        assert!(subscription.recv().await.is_none());
    }
}
