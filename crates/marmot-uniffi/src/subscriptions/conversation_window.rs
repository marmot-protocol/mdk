//! Independent receiver/commands and explicit native lifetime/deadline controls.
use super::{Mutex, StdMutex, take_snapshot};
use crate::{MarmotKitError, conversions::*};
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;

pub(crate) async fn conversation_deadline<T>(
    timeout_ms: u32,
    future: impl std::future::Future<Output = Result<T, MarmotKitError>>,
) -> Result<T, MarmotKitError> {
    let duration = Duration::from_millis(if timeout_ms == 0 {
        30_000
    } else {
        timeout_ms as u64
    });
    tokio::time::timeout(duration, future)
        .await
        .map_err(|_| MarmotKitError::ConversationWindowTimedOut)?
}

fn target_message_id(message_id_hex: String) -> Result<String, MarmotKitError> {
    crate::optional_message_id_hex(Some(message_id_hex))?
        .ok_or(MarmotKitError::ConversationWindowInvalidTarget)
}

#[derive(uniffi::Object)]
pub struct ConversationWindowSubscription {
    snapshot: StdMutex<Option<ConversationWindowSnapshotFfi>>,
    generation: String,
    conversion_cache: StdMutex<ConversationConversionCache>,
    commands: marmot_app::ConversationWindowHandle,
    receiver: Mutex<Option<marmot_app::RuntimeConversationWindowSubscription>>,
    closed: watch::Sender<bool>,
}
impl ConversationWindowSubscription {
    pub(crate) fn new(inner: marmot_app::RuntimeConversationWindowSubscription) -> Arc<Self> {
        let generation = inner.snapshot.revision.generation.clone();
        let mut cache = ConversationConversionCache::default();
        let snapshot = cache.convert(&inner.snapshot);
        Arc::new(Self {
            snapshot: StdMutex::new(Some(snapshot)),
            conversion_cache: StdMutex::new(cache),
            generation,
            commands: inner.window_handle(),
            receiver: Mutex::new(Some(inner)),
            closed: watch::channel(false).0,
        })
    }
    fn convert(
        &self,
        snapshot: &marmot_app::ConversationWindowSnapshot,
    ) -> ConversationWindowSnapshotFfi {
        self.conversion_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .convert(snapshot)
    }
    fn revision(
        &self,
        v: ConversationWindowRevisionFfi,
    ) -> Result<marmot_app::ConversationWindowRevision, MarmotKitError> {
        if *self.closed.borrow() {
            return Err(MarmotKitError::ConversationWindowClosed);
        }
        if v.generation != self.generation {
            return Err(MarmotKitError::ConversationWindowWrongGeneration);
        }
        Ok(marmot_app::ConversationWindowRevision {
            generation: v.generation,
            sequence: v.sequence,
        })
    }
    async fn command(
        &self,
        timeout_ms: u32,
        future: impl std::future::Future<
            Output = Result<
                marmot_app::ConversationWindowSnapshot,
                marmot_app::ConversationWindowError,
            >,
        >,
    ) -> Result<ConversationWindowSnapshotFfi, MarmotKitError> {
        let mut closed = self.closed.subscribe();
        if *closed.borrow() {
            return Err(MarmotKitError::ConversationWindowClosed);
        }
        tokio::select! {
            biased;
            _ = closed.changed() => Err(MarmotKitError::ConversationWindowClosed),
            result = conversation_deadline(timeout_ms, async { Ok(self.convert(&future.await?)) }) => result,
        }
    }
}
#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl ConversationWindowSubscription {
    /// Take once before next(). Complete replacements include every visible identity.
    pub fn snapshot(&self) -> Option<ConversationWindowSnapshotFfi> {
        take_snapshot(&self.snapshot)
    }
    /// One receiver; cancellation leaves pending replacements available. Worker replacement
    /// is terminal: reopen the conversation after Closed/None with a fresh generation.
    #[marmot_uniffi_macros::receive]
    pub async fn next(&self) -> Result<Option<ConversationWindowSnapshotFfi>, MarmotKitError> {
        let mut closed = self.closed.subscribe();
        if *closed.borrow() {
            return Ok(None);
        }
        tokio::select! {
            biased;
            _ = closed.changed() => Ok(None),
            result = async {
                let mut guard = self.receiver.lock().await;
                match guard.as_mut() {
                    Some(inner) => Ok(inner.recv().await?.map(|snapshot| self.convert(&snapshot))),
                    None => Ok(None),
                }
            } => result,
        }
    }
    /// Wake receivers/commands and release the retained runtime window. Idempotent.
    /// Drop the native object too when finished. Previously returned snapshots stay valid.
    pub async fn cancel(&self) {
        self.closed.send_replace(true);
        self.conversion_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .close();
        self.receiver.lock().await.take();
        take_snapshot(&self.snapshot);
    }
    /// 1–200 rows, at most 200 retained; report a new visible anchor to page beyond
    /// saturated context. Zero timeout uses 30 seconds. After timeout/cancellation an
    /// accepted command may still complete through next(); refresh before retrying.
    pub async fn page(
        &self,
        revision: ConversationWindowRevisionFfi,
        direction: ConversationPageDirectionFfi,
        count: u32,
        timeout_ms: u32,
    ) -> Result<ConversationWindowSnapshotFfi, MarmotKitError> {
        let revision = self.revision(revision)?;
        let direction = match direction {
            ConversationPageDirectionFfi::Older => marmot_app::ConversationPageDirection::Older,
            ConversationPageDirectionFfi::Newer => marmot_app::ConversationPageDirection::Newer,
        };
        self.command(
            timeout_ms,
            self.commands.page(&revision, direction, count as usize),
        )
        .await
    }
    /// Report a row in the installed replacement, not a pixel offset. No read acknowledgement.
    pub async fn set_visible_anchor(
        &self,
        revision: ConversationWindowRevisionFfi,
        message_id_hex: String,
        timeout_ms: u32,
    ) -> Result<ConversationWindowSnapshotFfi, MarmotKitError> {
        let revision = self.revision(revision)?;
        let id = target_message_id(message_id_hex)?;
        self.command(timeout_ms, self.commands.set_visible_anchor(&revision, &id))
            .await
    }
    /// Resume following new arrivals. Retains the current row budget (up to 200).
    pub async fn return_to_latest(
        &self,
        revision: ConversationWindowRevisionFfi,
        timeout_ms: u32,
    ) -> Result<ConversationWindowSnapshotFfi, MarmotKitError> {
        let revision = self.revision(revision)?;
        self.command(timeout_ms, self.commands.return_to_latest(&revision))
            .await
    }
    /// Missing targets fail explicitly. Commands may run while next() waits.
    pub async fn jump_to_message(
        &self,
        revision: ConversationWindowRevisionFfi,
        message_id_hex: String,
        timeout_ms: u32,
    ) -> Result<ConversationWindowSnapshotFfi, MarmotKitError> {
        let revision = self.revision(revision)?;
        let id = target_message_id(message_id_hex)?;
        self.command(timeout_ms, self.commands.jump_to_message(&revision, &id))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancel_closes_an_observed_pending_generic_command() {
        let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = marmot_app::MarmotApp::with_relay(dir.path(), relay.url().await.as_str());
        let mut client = app.client("alice").await.unwrap();
        let group = client
            .create_group("command cancellation", &[])
            .await
            .unwrap()
            .operation
            .expect("selected members create a group");
        drop(client);
        let runtime = app.runtime();
        let inner = runtime
            .open_conversation_window(
                "alice",
                &group,
                marmot_app::ConversationOpenQuery {
                    target: marmot_app::ConversationOpenTarget::Latest,
                    limit: 1,
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            inner.snapshot.anchor,
            marmot_app::ConversationOpenAnchorOutcome::Empty
        ));
        let window = ConversationWindowSubscription::new(inner);
        // This existing private generic wrapper is also used by real commands.
        // Only the supplied operation is Pending: native actor/I/O entry is not claimed.
        let mut command = Box::pin(window.command(0, std::future::pending()));
        assert!(futures::poll!(&mut command).is_pending());
        window.cancel().await;
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), command)
                .await
                .unwrap(),
            Err(MarmotKitError::ConversationWindowClosed)
        ));
        runtime.shutdown_and_close().await.unwrap();
    }
}
