//! Independent receiver/commands and explicit native lifetime/deadline controls.
use super::{Mutex, StdMutex, take_snapshot};
use crate::tokio_runtime::AbortOnDrop;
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

enum PendingConversion {
    /// Snapshot pulled from `inner.recv()`, waiting for the per-window
    /// conversion permit before spawning onto the blocking pool.
    Queued(Box<marmot_app::ConversationWindowSnapshot>),
    /// Blocking-pool conversion task holding the per-window conversion permit.
    Running(AbortOnDrop<ConversationWindowSnapshotFfi>),
}

struct WindowReceiver {
    inner: marmot_app::RuntimeConversationWindowSubscription,
    /// Single in-flight conversion for the replacement pulled from `inner`.
    /// Retaining the queued snapshot or running handle across caller
    /// cancellation lets a retry finish the same replacement without queuing
    /// duplicate conversions, while dropping the receiver on `cancel()` or
    /// clearing it on terminal closure discards queued work and aborts any
    /// unstarted task.
    pending_conversion: Option<PendingConversion>,
    /// Set once `inner` has observed terminal closure or a terminal error so
    /// subsequent `next()` calls return `Ok(None)` without dropping `inner`
    /// (which would cancel the native window handle and could mask a
    /// concurrent `command()`'s typed error reply).
    terminated: bool,
}
#[derive(uniffi::Object)]
pub struct ConversationWindowSubscription {
    snapshot: StdMutex<Option<ConversationWindowSnapshotFfi>>,
    generation: String,
    conversion_cache: Arc<StdMutex<ConversationConversionCache>>,
    /// Single-slot async permit acquired before spawning onto `spawn_blocking`
    /// so contending commands/receives wait asynchronously and cancellation
    /// discards queued conversions without occupying a blocking pool thread.
    conversion_permits: Arc<tokio::sync::Semaphore>,
    /// Coordinates one-shot cache close across overlapping `cancel()` calls so
    /// callers wait asynchronously for any in-flight conversion to release its
    /// permit instead of parking blocking-pool threads on `conversion_cache`.
    cache_cleanup: tokio::sync::OnceCell<()>,
    commands: marmot_app::ConversationWindowHandle,
    receiver: Mutex<Option<WindowReceiver>>,
    closed: watch::Sender<bool>,
    #[cfg(test)]
    blocking_conversions_started: Arc<std::sync::atomic::AtomicUsize>,
}
impl ConversationWindowSubscription {
    pub(crate) async fn open(
        inner: marmot_app::RuntimeConversationWindowSubscription,
    ) -> Result<Arc<Self>, MarmotKitError> {
        Self::open_with_cache(
            inner,
            Arc::new(StdMutex::new(ConversationConversionCache::default())),
            #[cfg(test)]
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        )
        .await
    }
    async fn open_with_cache(
        inner: marmot_app::RuntimeConversationWindowSubscription,
        conversion_cache: Arc<StdMutex<ConversationConversionCache>>,
        #[cfg(test)] blocking_conversions_started: Arc<std::sync::atomic::AtomicUsize>,
    ) -> Result<Arc<Self>, MarmotKitError> {
        let generation = inner.snapshot.revision.generation.clone();
        let commands = inner.window_handle();
        let conversion_permits = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = tokio::select! {
            biased;
            _ = commands.wait_for_closed() => return Err(MarmotKitError::ConversationWindowClosed),
            permit = Arc::clone(&conversion_permits).acquire_owned() => {
                permit.map_err(|_| MarmotKitError::ConversationWindowClosed)?
            }
        };
        // Close the native window handle immediately if opening is cancelled or
        // times out while the initial snapshot conversion is still blocked on
        // the blocking pool (where Tokio cannot abort a running closure).
        struct CloseHandleOnDrop(Option<marmot_app::ConversationWindowHandle>);
        impl Drop for CloseHandleOnDrop {
            fn drop(&mut self) {
                if let Some(handle) = self.0.take() {
                    handle.close();
                }
            }
        }
        let mut close_on_cancel = CloseHandleOnDrop(Some(commands.clone()));
        let cache = Arc::clone(&conversion_cache);
        #[cfg(test)]
        let started = Arc::clone(&blocking_conversions_started);
        let mut handle = AbortOnDrop(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            #[cfg(test)]
            started.fetch_add(1, std::sync::atomic::Ordering::Release);
            let converted = cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .convert(&inner.snapshot);
            (inner, converted)
        }));
        let (inner, snapshot) = tokio::select! {
            biased;
            _ = commands.wait_for_closed() => return Err(MarmotKitError::ConversationWindowClosed),
            result = &mut handle.0 => {
                result.map_err(|_| MarmotKitError::ConversationWindowClosed)?
            }
        };
        close_on_cancel.0 = None;
        Ok(Arc::new(Self {
            snapshot: StdMutex::new(Some(snapshot)),
            conversion_cache,
            conversion_permits,
            cache_cleanup: tokio::sync::OnceCell::new(),
            generation,
            commands,
            receiver: Mutex::new(Some(WindowReceiver {
                inner,
                pending_conversion: None,
                terminated: false,
            })),
            closed: watch::channel(false).0,
            #[cfg(test)]
            blocking_conversions_started,
        }))
    }
    fn spawn_conversion(
        cache: Arc<StdMutex<ConversationConversionCache>>,
        permit: tokio::sync::OwnedSemaphorePermit,
        snapshot: marmot_app::ConversationWindowSnapshot,
        #[cfg(test)] blocking_conversions_started: Arc<std::sync::atomic::AtomicUsize>,
    ) -> tokio::task::JoinHandle<ConversationWindowSnapshotFfi> {
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            #[cfg(test)]
            blocking_conversions_started.fetch_add(1, std::sync::atomic::Ordering::Release);
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .convert(&snapshot)
        })
    }
    async fn convert_with_cache(
        cache: Arc<StdMutex<ConversationConversionCache>>,
        permits: Arc<tokio::sync::Semaphore>,
        snapshot: marmot_app::ConversationWindowSnapshot,
        #[cfg(test)] blocking_conversions_started: Arc<std::sync::atomic::AtomicUsize>,
    ) -> Result<ConversationWindowSnapshotFfi, MarmotKitError> {
        let permit = permits
            .acquire_owned()
            .await
            .map_err(|_| MarmotKitError::ConversationWindowClosed)?;
        let mut handle = AbortOnDrop(Self::spawn_conversion(
            cache,
            permit,
            snapshot,
            #[cfg(test)]
            blocking_conversions_started,
        ));
        (&mut handle.0)
            .await
            .map_err(|error| MarmotKitError::Runtime {
                details: format!("conversation window conversion task failed: {error}"),
            })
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
            result = conversation_deadline(timeout_ms, async {
                let snapshot = future.await?;
                tokio::select! {
                    biased;
                    _ = self.commands.wait_for_closed() => {
                        Err(MarmotKitError::ConversationWindowClosed)
                    }
                    converted = Self::convert_with_cache(
                        Arc::clone(&self.conversion_cache),
                        Arc::clone(&self.conversion_permits),
                        snapshot,
                        #[cfg(test)]
                        Arc::clone(&self.blocking_conversions_started),
                    ) => converted,
                }
            }) => result,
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
                let Some(state) = guard.as_mut() else {
                    return Ok(None);
                };
                if state.terminated {
                    return Ok(None);
                }
                let terminal_or_converted = {
                    let inner = &mut state.inner;
                    let pending = &mut state.pending_conversion;
                    if pending.is_none() {
                        match inner.recv().await? {
                            Some(snapshot) => {
                                *pending = Some(PendingConversion::Queued(Box::new(snapshot)));
                            }
                            None => {
                                state.terminated = true;
                                return Ok(None);
                            }
                        }
                    }
                    let queued_terminal = if matches!(pending, Some(PendingConversion::Queued(_))) {
                        let acquired = tokio::select! {
                            biased;
                            terminal = inner.wait_for_terminal() => Err(terminal),
                            permit = Arc::clone(&self.conversion_permits).acquire_owned() => Ok(permit),
                        };
                        match acquired {
                            Err(terminal) => Some(terminal),
                            Ok(Err(_closed)) => Some(Ok(())),
                            Ok(Ok(permit)) => {
                                let Some(PendingConversion::Queued(snapshot)) = pending.take()
                                else {
                                    unreachable!("pending conversion verified as Queued above");
                                };
                                *pending = Some(PendingConversion::Running(AbortOnDrop(
                                    Self::spawn_conversion(
                                        Arc::clone(&self.conversion_cache),
                                        permit,
                                        *snapshot,
                                        #[cfg(test)]
                                        Arc::clone(&self.blocking_conversions_started),
                                    ),
                                )));
                                None
                            }
                        }
                    } else {
                        None
                    };
                    if let Some(terminal) = queued_terminal {
                        Err(terminal)
                    } else {
                        let Some(PendingConversion::Running(handle)) = pending.as_mut() else {
                            unreachable!("pending conversion transitioned to Running above");
                        };
                        tokio::select! {
                            biased;
                            terminal = inner.wait_for_terminal() => Err(terminal),
                            result = &mut handle.0 => Ok(result
                                .map(Some)
                                .map_err(|error| MarmotKitError::Runtime {
                                    details: format!(
                                        "conversation window conversion task failed: {error}"
                                    ),
                                })),
                        }
                    }
                };
                match terminal_or_converted {
                    Ok(converted) => {
                        state.pending_conversion = None;
                        converted
                    }
                    Err(terminal) => {
                        state.pending_conversion = None;
                        state.terminated = true;
                        match terminal {
                            Ok(()) => Ok(None),
                            Err(error) => Err(error.into()),
                        }
                    }
                }
            } => result,
        }
    }
    /// Wake receivers/commands and release the retained runtime window. Idempotent.
    /// Drop the native object too when finished. Previously returned snapshots stay valid.
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn cancel(&self) {
        self.closed.send_replace(true);
        take_snapshot(&self.snapshot);
        self.receiver.lock().await.take();
        self.cache_cleanup
            .get_or_init(|| async {
                let permit = Arc::clone(&self.conversion_permits)
                    .acquire_owned()
                    .await
                    .ok();
                self.conversion_permits.close();
                let cache = Arc::clone(&self.conversion_cache);
                let _ = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .close();
                })
                .await;
            })
            .await;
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
    /// Resume following new arrivals, with as many rows as the window opened with.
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
        let window = ConversationWindowSubscription::open(inner).await.unwrap();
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

    #[test]
    fn command_conversion_runs_off_async_worker_thread() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_stack_size(8 * 1024 * 1024)
            .enable_all()
            .build()
            .unwrap();
        let (relay, _dir, _app, window, snapshot, runtime) = rt.block_on(async {
            let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
            let dir = tempfile::tempdir().unwrap();
            marmot_account::AccountHome::open(dir.path())
                .create_account("alice")
                .unwrap();
            let app = marmot_app::MarmotApp::with_relay(dir.path(), relay.url().await.as_str());
            let mut client = app.client("alice").await.unwrap();
            let group = client
                .create_group("offload conversion", &[])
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
                        limit: 10,
                    },
                )
                .await
                .unwrap();
            let snapshot = inner.snapshot.clone();
            let window = ConversationWindowSubscription::open(inner).await.unwrap();
            (relay, dir, app, window, snapshot, runtime)
        });
        let _ = &relay;

        // Hold the conversion cache mutex on this external thread while a
        // conversation command runs on the 1-worker Tokio runtime. The command
        // future signals right before returning `Ok(snapshot)` so `command_task`
        // enters `convert_with_cache` on the sole async worker before we spawn
        // the probe. Because `convert_with_cache` runs on Tokio's blocking pool,
        // the sole async worker stays free to run unrelated async tasks.
        let guard = window
            .conversion_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cancel_snapshot = snapshot.clone();
        let (converting_tx, converting_rx) = std::sync::mpsc::channel();
        let command_window = Arc::clone(&window);
        let command_task = rt.spawn(async move {
            command_window
                .command(0, async move {
                    let _ = converting_tx.send(());
                    Ok(snapshot)
                })
                .await
        });
        // Use wall-clock deadlines outside `rt` and always release `guard`
        // before asserting so a regression blocking the sole Tokio worker
        // unblocks and fails cleanly instead of hanging CI.
        let reached_handoff = converting_rx.recv_timeout(Duration::from_secs(10));
        let probe_result = if reached_handoff.is_ok() {
            let (probe_tx, probe_rx) = std::sync::mpsc::channel();
            let _probe = rt.spawn(async move {
                let _ = probe_tx.send(42u32);
            });
            Some(probe_rx.recv_timeout(Duration::from_secs(10)))
        } else {
            None
        };
        drop(guard);
        reached_handoff.expect("command future reached conversion handoff");
        assert_eq!(
            probe_result
                .unwrap()
                .expect("single async worker must stay responsive while conversion waits"),
            42
        );

        let converted = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), command_task)
                .await
                .expect("command completes once conversion cache unlocks")
                .unwrap()
                .unwrap()
        });
        assert_eq!(converted.revision.generation, window.generation);
        rt.block_on(async {
            window.cancel().await;
            runtime.shutdown_and_close().await.unwrap();
        });

        // Cancelling `convert_with_cache` while its blocking job is still queued
        // aborts the unstarted task so abandoned opens/commands do not pile up
        // behind blocking-pool contention.
        let single_blocking_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let blocker = single_blocking_rt.spawn_blocking(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
        });
        entered_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("single blocking thread occupied");

        let cache = Arc::new(StdMutex::new(ConversationConversionCache::default()));
        {
            let _entered = single_blocking_rt.enter();
            let mut fut = std::pin::pin!(ConversationWindowSubscription::convert_with_cache(
                Arc::clone(&cache),
                Arc::new(tokio::sync::Semaphore::new(1)),
                cancel_snapshot,
                Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            ));
            let waker = futures::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            assert!(
                std::future::Future::poll(fut.as_mut(), &mut cx).is_pending(),
                "convert_with_cache must queue onto the saturated blocking pool and return Pending"
            );
            // Dropping `fut` after polling to `Pending` triggers `AbortOnDrop`
            // on the queued blocking handle.
        }

        // Hold `cache` across releasing the sole blocking thread: if the queued
        // conversion had not been aborted on drop, it would run first and block
        // the sole blocking thread on `cache_guard`, starving `follow_up`.
        let cache_guard = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        release_tx.send(()).unwrap();
        let (follow_up_tx, follow_up_rx) = std::sync::mpsc::channel();
        let _follow_up = single_blocking_rt.spawn_blocking(move || {
            let _ = follow_up_tx.send(99u32);
        });
        let follow_up_result = follow_up_rx.recv_timeout(Duration::from_secs(10));
        drop(cache_guard);
        single_blocking_rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), blocker)
                .await
                .expect("blocking thread released")
                .unwrap();
        });
        assert_eq!(
            follow_up_result
                .expect("aborted queued conversion must not execute or hold the blocking thread"),
            99
        );
        assert_eq!(Arc::strong_count(&cache), 1);
    }

    #[tokio::test]
    async fn cancel_drops_native_window_even_when_cancelled_while_cache_cleanup_waits() {
        let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = marmot_app::MarmotApp::with_relay(dir.path(), relay.url().await.as_str());
        let mut client = app.client("alice").await.unwrap();
        let group = client
            .create_group("cancel teardown", &[])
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
        let window = ConversationWindowSubscription::open(inner).await.unwrap();

        // Hold `conversion_cache` on a separate OS thread while polling the
        // exported `__ffi_cancel()` wrapper once on the current-thread runtime,
        // then drop it before the spawned teardown body has even been polled.
        let cache = Arc::clone(&window.conversion_cache);
        let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _guard = cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = locked_tx.send(());
            let _ = release_rx.recv();
        });
        locked_rx.await.expect("cache holder acquired lock");
        {
            let mut cancel_fut = Box::pin(window.__ffi_cancel());
            assert!(futures::poll!(&mut cancel_fut).is_pending());
        }

        // Even though the caller cancelled before the exported task was polled
        // and `conversion_cache` is still held, the surviving export task must
        // clear the snapshot and drop the native receiver promptly.
        tokio::time::timeout(Duration::from_secs(10), async {
            while window.receiver.lock().await.is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("receiver dropped despite caller cancelling exported cancel()");
        assert!(window.snapshot().is_none());
        let _ = release_tx.send(());
        holder.join().expect("cache holder thread exits");

        // Once unlocked, cache cleanup also completes on the blocking pool.
        tokio::time::timeout(Duration::from_secs(10), async {
            while !window
                .conversion_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_closed()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("conversion cache closed despite caller cancelling exported cancel()");

        runtime.shutdown_and_close().await.unwrap();
    }

    #[test]
    fn next_conversion_runs_off_async_worker_and_survives_external_caller_thread() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (relay, dir, app, runtime, group, window) = rt.block_on(async {
            let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
            let relay_url = relay.url().await.to_string();
            let dir = tempfile::tempdir().unwrap();
            marmot_account::AccountHome::open(dir.path())
                .create_account("alice")
                .unwrap();
            let app = marmot_app::MarmotApp::with_relay(dir.path(), relay_url.as_str());
            let mut client = app.client("alice").await.unwrap();
            let group = client
                .create_group("next conversion offload", &[])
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
                        limit: 10,
                    },
                )
                .await
                .unwrap();
            let window = ConversationWindowSubscription::open(inner).await.unwrap();
            (relay, dir, app, runtime, group, window)
        });
        let _ = (&relay, &dir, &app);

        // Settle any initial asynchronous authority-upgrade snapshot before
        // locking `conversion_cache` so cancellation below unambiguously
        // operates on the `"trigger stream update 1"` replacement.
        rt.block_on(async {
            runtime
                .send_message("alice", &group, b"warmup stream settle".to_vec())
                .await
                .unwrap();
            loop {
                let snap = tokio::time::timeout(Duration::from_secs(10), window.next())
                    .await
                    .expect("warmup next() yielded snapshot")
                    .unwrap()
                    .expect("warmup window remained open");
                if snap
                    .messages
                    .iter()
                    .any(|m| m.timeline.plaintext == "warmup stream settle")
                {
                    break;
                }
            }
        });

        // 1. On the 1-worker multi-thread runtime, hold `conversion_cache` while
        //    `next()` receives a new snapshot from `send_message`. Because
        //    `next()` offloads conversion via `spawn_blocking`, the sole async
        //    worker remains free to run an independent async probe while
        //    `next()` waits on the cache mutex — AND cancelling `next()` mid-
        //    conversion preserves the pending replacement for the next caller.
        //    Wait on OS wall-clock deadlines outside `rt` and always release
        //    `guard` before asserting or joining `next_task` so an inline
        //    regression fails cleanly instead of deadlocking CI.
        let guard = window
            .conversion_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next_window = Arc::clone(&window);
        let next_task = rt.spawn(async move { next_window.next().await });
        let (sent_tx, sent_rx) = std::sync::mpsc::channel();
        let send_runtime = runtime.clone();
        let send_group = group.clone();
        let _send_task = rt.spawn(async move {
            let res = send_runtime
                .send_message("alice", &send_group, b"trigger stream update 1".to_vec())
                .await;
            let _ = sent_tx.send(res);
        });
        let send_result = sent_rx.recv_timeout(Duration::from_secs(10));
        // Wait on an OS wall-clock deadline until `next_task` has pulled the
        // replacement into `pending` and cloned `conversion_cache` into
        // `spawn_blocking`.
        let entered_deadline = std::time::Instant::now() + Duration::from_secs(10);
        let entered_conversion = if send_result.as_ref().is_ok_and(Result::is_ok) {
            loop {
                if Arc::strong_count(&window.conversion_cache) >= 2 {
                    break true;
                }
                if std::time::Instant::now() >= entered_deadline {
                    break false;
                }
                std::thread::yield_now();
            }
        } else {
            false
        };
        let probe_result = if entered_conversion {
            let (probe_tx, probe_rx) = std::sync::mpsc::channel();
            let _probe = rt.spawn(async move {
                let _ = probe_tx.send(77u32);
            });
            Some(probe_rx.recv_timeout(Duration::from_secs(10)))
        } else {
            None
        };
        // Cancel `next_task` while its conversion is still blocked on the cache
        // lock, wait for cancellation on an external wall-clock deadline only
        // when the probe proved the async worker is free, and ALWAYS release
        // `guard` before asserting.
        next_task.abort();
        let abort_result = if probe_result.as_ref().is_some_and(|r| *r == Ok(77)) {
            let (aborted_tx, aborted_rx) = std::sync::mpsc::channel();
            let _join = rt.spawn(async move {
                let _ = next_task.await;
                let _ = aborted_tx.send(());
            });
            Some(aborted_rx.recv_timeout(Duration::from_secs(10)))
        } else {
            None
        };
        drop(guard);
        send_result
            .expect("send_message completed while conversion cache was held")
            .expect("send_message succeeded");
        assert!(
            entered_conversion,
            "next() entered spawn_blocking conversion"
        );
        assert_eq!(
            probe_result
                .unwrap()
                .expect("async worker remained responsive while next() waited on conversion_cache"),
            77
        );
        abort_result
            .unwrap()
            .expect("aborted next() task cancelled while conversion_cache was held");
        // Calling `next()` after aborting `next_task` must recover the
        // preserved replacement cleanly and observe `"trigger stream update 1"`
        // (looping past any intermediate delivery-state update from the warmup
        // message that raced ahead of the send).
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let recovered = window
                        .next()
                        .await
                        .unwrap()
                        .expect("window yielded preserved replacement");
                    if recovered
                        .messages
                        .iter()
                        .any(|m| m.timeline.plaintext == "trigger stream update 1")
                    {
                        break;
                    }
                }
            })
            .await
            .expect("next() returned preserved replacement with trigger stream update 1");
        });

        // 2. From a `tokio::task::LocalSet` driven by a multi-thread runtime's
        //    `block_on`, `next()` must complete cleanly without panicking (unlike
        //    `tokio::task::block_in_place`, which panics inside `LocalSet`).
        rt.block_on(async {
            runtime
                .send_message("alice", &group, b"trigger stream update localset".to_vec())
                .await
                .unwrap();
        });
        let local_update =
            rt.block_on(async {
                let local = tokio::task::LocalSet::new();
                local
                    .run_until(async {
                        tokio::time::timeout(Duration::from_secs(10), async {
                            loop {
                                let update = window
                                    .next()
                                    .await
                                    .unwrap()
                                    .expect("window yielded update inside LocalSet");
                                if update.messages.iter().any(|m| {
                                    m.timeline.plaintext == "trigger stream update localset"
                                }) {
                                    break update;
                                }
                            }
                        })
                        .await
                        .expect("next() observed localset message inside LocalSet")
                    })
                    .await
            });
        assert!(
            local_update
                .messages
                .iter()
                .any(|m| m.timeline.plaintext == "trigger stream update localset")
        );

        // 3. From an external non-Tokio caller thread (matching Swift/Kotlin
        //    polling `#[receive]` via `poll_on_caller`), `__ffi_next()` must
        //    complete cleanly.
        rt.block_on(async {
            runtime
                .send_message("alice", &group, b"trigger stream update 2".to_vec())
                .await
                .unwrap();
        });
        let ext_window = Arc::clone(&window);
        let ext_update = std::thread::spawn(move || {
            let handle = crate::tokio_runtime::handle().unwrap();
            let _entered = handle.enter();
            futures::executor::block_on(tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let update = ext_window
                        .__ffi_next()
                        .await
                        .unwrap()
                        .expect("window yielded update on external caller thread");
                    if update
                        .messages
                        .iter()
                        .any(|m| m.timeline.plaintext == "trigger stream update 2")
                    {
                        break update;
                    }
                }
            }))
            .expect("external caller thread next() completed within timeout")
        })
        .join()
        .expect("external caller thread must not panic in next()");
        assert!(
            ext_update
                .messages
                .iter()
                .any(|m| m.timeline.plaintext == "trigger stream update 2")
        );

        // 4. Account removal while the runtime stays running: cancel `next()`
        //    while its conversion is blocked on `conversion_cache`, remove the
        //    account (closing the window actor via account reset), and verify
        //    `window.next()` immediately returns `Ok(None)` and discards the
        //    pending conversion BEFORE `conversion_cache` is released.
        let removal_guard = window
            .conversion_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removal_window = Arc::clone(&window);
        let removal_next = rt.spawn(async move { removal_window.next().await });
        rt.block_on(async {
            runtime
                .send_message(
                    "alice",
                    &group,
                    b"trigger stream update before account removal".to_vec(),
                )
                .await
                .unwrap();
        });
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), async {
                while Arc::strong_count(&window.conversion_cache) < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("next() entered spawn_blocking conversion before account removal");
        });
        removal_next.abort();
        let _ = rt.block_on(removal_next);
        rt.block_on(async {
            runtime.sign_out_and_wipe("alice").await.unwrap();
        });
        // `removal_guard` is STILL held and the runtime is STILL running:
        // `window.next()` must observe actor closure and return `Ok(None)`
        // without waiting for conversion.
        let after_removal = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), window.next())
                .await
                .expect("next() returned immediately on account removal while conversion was held")
                .unwrap()
        });
        assert!(
            after_removal.is_none(),
            "next() must return None after account removal even with a retained pending conversion"
        );
        drop(removal_guard);
        rt.block_on(async {
            window.cancel().await;
        });

        // 5. Runtime shutdown while a pending conversion is blocked on
        //    `conversion_cache` on a live account: cancel `next()` mid-
        //    conversion, shut down the runtime, and verify `next()` immediately
        //    returns `Ok(None)` BEFORE releasing `conversion_cache`.
        let (bob_group, bob_window) = rt.block_on(async {
            marmot_account::AccountHome::open(dir.path())
                .create_account("bob")
                .unwrap();
            let mut client = app.client("bob").await.unwrap();
            let bob_group = client
                .create_group("shutdown test", &[])
                .await
                .unwrap()
                .operation
                .expect("bob creates a group");
            drop(client);
            runtime.reconcile_accounts().await.unwrap();
            let inner = runtime
                .open_conversation_window(
                    "bob",
                    &bob_group,
                    marmot_app::ConversationOpenQuery {
                        target: marmot_app::ConversationOpenTarget::Latest,
                        limit: 10,
                    },
                )
                .await
                .unwrap();
            let bob_window = ConversationWindowSubscription::open(inner).await.unwrap();
            (bob_group, bob_window)
        });
        let shutdown_guard = bob_window
            .conversion_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let shutdown_window = Arc::clone(&bob_window);
        let shutdown_next = rt.spawn(async move { shutdown_window.next().await });
        rt.block_on(async {
            runtime
                .send_message(
                    "bob",
                    &bob_group,
                    b"trigger stream update before shutdown".to_vec(),
                )
                .await
                .unwrap();
        });
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), async {
                while Arc::strong_count(&bob_window.conversion_cache) < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("next() entered spawn_blocking conversion before shutdown");
        });
        shutdown_next.abort();
        let _ = rt.block_on(shutdown_next);
        rt.block_on(async {
            runtime.shutdown_and_close().await.unwrap();
        });
        // `shutdown_guard` is STILL held: `bob_window.next()` must observe
        // runtime shutdown and return `Ok(None)` without waiting for conversion.
        let after_shutdown = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), bob_window.next())
                .await
                .expect("next() returned immediately on runtime shutdown while conversion was held")
                .unwrap()
        });
        assert!(
            after_shutdown.is_none(),
            "next() must return None after runtime shutdown even with a retained pending conversion"
        );
        drop(shutdown_guard);
        rt.block_on(async {
            bob_window.cancel().await;
        });
    }

    #[test]
    fn open_command_and_next_observe_native_closure_while_conversion_is_blocked() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (relay, dir, app, runtime) = rt.block_on(async {
            let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
            let relay_url = relay.url().await.to_string();
            let dir = tempfile::tempdir().unwrap();
            let app = marmot_app::MarmotApp::with_relay(dir.path(), &relay_url);
            let runtime = app.runtime();
            (relay, dir, app, runtime)
        });
        let _ = &relay;

        let setup_account = |label: &'static str| {
            rt.block_on(async {
                marmot_account::AccountHome::open(dir.path())
                    .create_account(label)
                    .unwrap();
                let mut client = app.client(label).await.unwrap();
                let group = client
                    .create_group(&format!("window-{label}"), &[])
                    .await
                    .unwrap()
                    .operation
                    .expect("created group");
                drop(client);
                runtime.reconcile_accounts().await.unwrap();
                group
            })
        };

        // 1. `open()` must return `ConversationWindowClosed` if the account is
        //    wiped while initial conversion is still blocked on the cache lock,
        //    BEFORE the cache lock is released.
        let alice_group = setup_account("alice");
        let alice_inner = rt.block_on(async {
            runtime
                .open_conversation_window(
                    "alice",
                    &alice_group,
                    marmot_app::ConversationOpenQuery {
                        target: marmot_app::ConversationOpenTarget::Latest,
                        limit: 10,
                    },
                )
                .await
                .unwrap()
        });
        let open_cache = Arc::new(StdMutex::new(ConversationConversionCache::default()));
        let open_started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let open_guard = open_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let open_cache_task = Arc::clone(&open_cache);
        let open_started_task = Arc::clone(&open_started);
        let open_task = rt.spawn(async move {
            ConversationWindowSubscription::open_with_cache(
                alice_inner,
                open_cache_task,
                open_started_task,
            )
            .await
        });
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), async {
                while open_started.load(std::sync::atomic::Ordering::Acquire) < 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("open_with_cache entered spawn_blocking conversion");
            runtime.sign_out_and_wipe("alice").await.unwrap();
        });
        let open_result = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), open_task)
                .await
                .expect("open_with_cache returned on account wipe before conversion was released")
                .unwrap()
        });
        assert!(
            matches!(open_result, Err(MarmotKitError::ConversationWindowClosed)),
            "open_with_cache must fail with ConversationWindowClosed on account wipe"
        );
        drop(open_guard);

        // 2. `command()` (`return_to_latest`) must return
        //    `ConversationWindowClosed` if the account is wiped while reply
        //    conversion is blocked on `conversion_cache`, BEFORE the lock is
        //    released.
        let bob_group = setup_account("bob");
        let bob_window = rt.block_on(async {
            let bob_inner = runtime
                .open_conversation_window(
                    "bob",
                    &bob_group,
                    marmot_app::ConversationOpenQuery {
                        target: marmot_app::ConversationOpenTarget::Latest,
                        limit: 10,
                    },
                )
                .await
                .unwrap();
            ConversationWindowSubscription::open(bob_inner)
                .await
                .unwrap()
        });
        let bob_rev = bob_window.snapshot().unwrap().revision;
        let cmd_guard = bob_window
            .conversion_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bob_window_cmd = Arc::clone(&bob_window);
        let cmd_task =
            rt.spawn(async move { bob_window_cmd.return_to_latest(bob_rev, 30_000).await });
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), async {
                while Arc::strong_count(&bob_window.conversion_cache) < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("command entered spawn_blocking conversion");
            runtime.sign_out_and_wipe("bob").await.unwrap();
        });
        let cmd_result = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), cmd_task)
                .await
                .expect("command returned on account wipe before conversion was released")
                .unwrap()
        });
        assert!(
            matches!(cmd_result, Err(MarmotKitError::ConversationWindowClosed)),
            "command must fail with ConversationWindowClosed on account wipe"
        );
        drop(cmd_guard);
        rt.block_on(async {
            bob_window.cancel().await;
        });

        // 3. `next()` delivers a terminal error observed during a blocked
        //    conversion ONCE, and retires the receiver so the immediately
        //    following `next()` returns `Ok(None)` instead of repeating the
        //    same error.
        let carol_group = setup_account("carol");
        let carol_window = rt.block_on(async {
            let carol_inner = runtime
                .open_conversation_window(
                    "carol",
                    &carol_group,
                    marmot_app::ConversationOpenQuery {
                        target: marmot_app::ConversationOpenTarget::Latest,
                        limit: 10,
                    },
                )
                .await
                .unwrap();
            ConversationWindowSubscription::open(carol_inner)
                .await
                .unwrap()
        });
        let carol_rev = carol_window.snapshot().unwrap().revision;
        let next_guard = carol_window
            .conversion_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let carol_window_next = Arc::clone(&carol_window);
        let next_task = rt.spawn(async move { carol_window_next.next().await });
        rt.block_on(async {
            runtime
                .send_message(
                    "carol",
                    &carol_group,
                    b"trigger update before terminal storage close".to_vec(),
                )
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                while Arc::strong_count(&carol_window.conversion_cache) < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("next() entered spawn_blocking conversion");
            // Delete carol's group locally and prod the window actor so it
            // emits a terminal UnknownGroup error into `updates` and exits.
            assert!(
                runtime
                    .delete_group_local("carol", &carol_group)
                    .await
                    .unwrap()
            );
            let _ = carol_window
                .commands
                .return_to_latest(&marmot_app::ConversationWindowRevision {
                    generation: carol_rev.generation,
                    sequence: carol_rev.sequence,
                })
                .await;
        });
        let first_after_terminal = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), next_task)
                .await
                .expect("next() returned terminal error before conversion was released")
                .unwrap()
        });
        assert!(
            matches!(
                first_after_terminal,
                Err(MarmotKitError::Runtime { ref details }) if details == "record not found"
            ),
            "first next() after local group deletion must surface StorageError::NotFound (got {first_after_terminal:?})"
        );
        let second_after_terminal = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), carol_window.next())
                .await
                .expect("second next() returned immediately")
                .unwrap()
        });
        assert!(
            second_after_terminal.is_none(),
            "second next() after a terminal error must return Ok(None), never repeat the error"
        );
        drop(next_guard);
        rt.block_on(async {
            carol_window.cancel().await;
        });

        // 4. Native actor closure must NOT hide a command's typed error: even
        //    when the actor has already sent `UnknownGroup` and exited before
        //    the UniFFI command waiter resumes, `command()` surfaces
        //    `UnknownGroup` instead of replacing it with
        //    `ConversationWindowClosed`.
        let dave_group = setup_account("dave");
        let dave_window = rt.block_on(async {
            let dave_inner = runtime
                .open_conversation_window(
                    "dave",
                    &dave_group,
                    marmot_app::ConversationOpenQuery {
                        target: marmot_app::ConversationOpenTarget::Latest,
                        limit: 10,
                    },
                )
                .await
                .unwrap();
            ConversationWindowSubscription::open(dave_inner)
                .await
                .unwrap()
        });
        let dave_rev = dave_window.snapshot().unwrap().revision;
        let live_cmd_err = rt.block_on(async {
            assert!(
                runtime
                    .delete_group_local("dave", &dave_group)
                    .await
                    .unwrap()
            );
            dave_window.return_to_latest(dave_rev, 30_000).await
        });
        assert!(
            matches!(
                live_cmd_err,
                Err(MarmotKitError::Runtime { ref details }) if details == "record not found"
            ) || matches!(live_cmd_err, Err(MarmotKitError::ConversationWindowClosed)),
            "return_to_latest racing local group deletion must surface StorageError::NotFound or ConversationWindowClosed if the invalidation refresh retired the actor first (got {live_cmd_err:?})"
        );
        // Deterministic race: actor has already exited (`wait_for_closed()` is
        // immediately ready) AND the command future is already ready with a
        // typed `UnknownGroup` error.
        let ready_cmd_err = rt.block_on(async {
            dave_window.commands.wait_for_closed().await;
            dave_window
                .command(
                    30_000,
                    std::future::ready(Err(marmot_app::ConversationWindowError::App(Arc::new(
                        marmot_app::AppError::UnknownGroup(hex::encode(dave_group.as_slice())),
                    )))),
                )
                .await
        });
        assert!(
            matches!(ready_cmd_err, Err(MarmotKitError::UnknownGroup { .. })),
            "ready typed command error must win over post-reply actor exit (got {ready_cmd_err:?})"
        );

        rt.block_on(async {
            dave_window.cancel().await;
            runtime.shutdown_and_close().await.unwrap();
        });
    }

    #[test]
    fn next_terminal_retirement_preserves_concurrent_command_typed_error() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_stack_size(8 * 1024 * 1024)
            .enable_all()
            .build()
            .unwrap();
        let (relay, _dir, _app, runtime, group, window) = rt.block_on(async {
            let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
            let relay_url = relay.url().await.to_string();
            let dir = tempfile::tempdir().unwrap();
            marmot_account::AccountHome::open(dir.path())
                .create_account("alice")
                .unwrap();
            let app = marmot_app::MarmotApp::with_relay(dir.path(), &relay_url);
            let mut client = app.client("alice").await.unwrap();
            let group = client
                .create_group("terminal-race", &[])
                .await
                .unwrap()
                .operation
                .expect("created group");
            drop(client);
            let runtime = app.runtime();
            runtime.reconcile_accounts().await.unwrap();
            let inner = runtime
                .open_conversation_window(
                    "alice",
                    &group,
                    marmot_app::ConversationOpenQuery {
                        target: marmot_app::ConversationOpenTarget::Latest,
                        limit: 10,
                    },
                )
                .await
                .unwrap();
            let window = ConversationWindowSubscription::open(inner).await.unwrap();
            (relay, dir, app, runtime, group, window)
        });
        let _ = &relay;
        // A sequence the window never published is always stale. The actor
        // answers it without reading the group, so neither the deletion below
        // nor a busy account worker can change the reply.
        let stale = ConversationWindowRevisionFfi {
            sequence: u64::MAX,
            ..window.snapshot().unwrap().revision
        };
        let cache_guard = window
            .conversion_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let window_next = Arc::clone(&window);
        let next_task = rt.spawn(async move { window_next.next().await });
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let rt_handle = rt.handle().clone();
        let race_runtime = runtime.clone();
        let race_group = group.clone();
        let race_window = Arc::clone(&window);
        let driver = std::thread::spawn(move || {
            let outcome = rt_handle.block_on(async move {
                race_runtime
                    .send_message(
                        "alice",
                        &race_group,
                        b"trigger conversion before delete".to_vec(),
                    )
                    .await
                    .unwrap();
                while Arc::strong_count(&race_window.conversion_cache) < 2 {
                    tokio::task::yield_now().await;
                }
                // Park a command that has reached the actor but whose reply the
                // caller has not read. Poll unconstrained so Tokio's coop
                // budget cannot pause `mpsc::Sender::send` before the command
                // is queued, and yield before retrying if the actor answers
                // within this first poll.
                let mut parked = loop {
                    let mut command = Box::pin(race_window.return_to_latest(stale.clone(), 30_000));
                    if futures::poll!(std::pin::pin!(tokio::task::coop::unconstrained(
                        &mut command
                    )))
                    .is_pending()
                    {
                        break command;
                    }
                    tokio::task::yield_now().await;
                };
                // The actor answers commands in order, so this reply proves the
                // parked command was answered before the group is deleted.
                let answered = race_window.return_to_latest(stale, 30_000).await;
                let deleted = race_runtime
                    .delete_group_local("alice", &race_group)
                    .await
                    .unwrap();
                // Retire `next()` before the parked caller resumes. Retiring
                // keeps `state.inner`, so the native handle's close token stays
                // uncancelled and cannot replace the reply already waiting.
                let first_next = next_task.await.unwrap();
                let second_next = race_window.next().await;
                (
                    answered,
                    deleted,
                    first_next,
                    second_next,
                    parked.as_mut().await,
                )
            });
            let _ = done_tx.send(outcome);
        });
        let phase_result = done_rx.recv_timeout(Duration::from_secs(10));
        // Always release `cache_guard` BEFORE asserting or joining so an inline
        // conversion regression unblocks the sole Tokio worker and fails
        // cleanly instead of hanging CI.
        drop(cache_guard);
        let (answered, deleted, first_next, second_next, parked) =
            phase_result.expect("terminal retirement race completed without blocking sole worker");
        driver.join().unwrap();
        assert!(
            matches!(answered, Err(MarmotKitError::ConversationWindowStale)),
            "the actor must answer an unknown revision as stale (got {answered:?})"
        );
        assert!(deleted);
        assert!(
            matches!(
                first_next,
                Err(MarmotKitError::Runtime { ref details }) if details == "record not found"
            ),
            "first next() must surface StorageError::NotFound (got {first_next:?})"
        );
        assert!(
            second_next.unwrap().is_none(),
            "second next() after terminal retirement must return Ok(None)"
        );
        assert!(
            matches!(parked, Err(MarmotKitError::ConversationWindowStale)),
            "retiring next() must not cancel ConversationWindowHandle and mask the concurrent command's typed error (got {parked:?})"
        );
        rt.block_on(async {
            window.cancel().await;
            runtime.shutdown_and_close().await.unwrap();
        });
    }

    #[test]
    fn overlapping_cancel_waits_asynchronously_for_in_flight_conversion() {
        // Only 2 blocking threads total: thread 1 runs the blocked conversion
        // while two overlapping `cancel()` calls wait asynchronously. If
        // `cancel()` spawned blocking tasks while conversion still held the
        // permit, the second blocking thread would be parked on
        // `conversion_cache` and the independent `spawn_blocking` probe below
        // would stall.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(2)
            .thread_stack_size(8 * 1024 * 1024)
            .enable_all()
            .build()
            .unwrap();
        let (relay, _dir, _app, runtime, group, window) = rt.block_on(async {
            let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
            let relay_url = relay.url().await.to_string();
            let dir = tempfile::tempdir().unwrap();
            marmot_account::AccountHome::open(dir.path())
                .create_account("alice")
                .unwrap();
            let app = marmot_app::MarmotApp::with_relay(dir.path(), &relay_url);
            let mut client = app.client("alice").await.unwrap();
            let group = client
                .create_group("cancel-async-wait", &[])
                .await
                .unwrap()
                .operation
                .expect("created group");
            drop(client);
            let runtime = app.runtime();
            runtime.reconcile_accounts().await.unwrap();
            let inner = runtime
                .open_conversation_window(
                    "alice",
                    &group,
                    marmot_app::ConversationOpenQuery {
                        target: marmot_app::ConversationOpenTarget::Latest,
                        limit: 10,
                    },
                )
                .await
                .unwrap();
            let window = ConversationWindowSubscription::open(inner).await.unwrap();
            (relay, dir, app, runtime, group, window)
        });
        let _ = &relay;
        let cache_guard = window
            .conversion_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let baseline_conversions = window
            .blocking_conversions_started
            .load(std::sync::atomic::Ordering::Acquire);
        let window_next = Arc::clone(&window);
        let next_task = rt.spawn(async move { window_next.next().await });
        // Drive the overlapping-cancel assertions on `rt` behind OS wall-clock
        // deadlines and ALWAYS drop `cache_guard` before asserting so a
        // regression blocking the sole worker or blocking pool fails cleanly
        // instead of hanging CI.
        let (sent_tx, sent_rx) = std::sync::mpsc::channel();
        let send_runtime = runtime.clone();
        let send_group = group.clone();
        let _send_task = rt.spawn(async move {
            let res = send_runtime
                .send_message("alice", &send_group, b"occupy blocking conversion".to_vec())
                .await;
            let _ = sent_tx.send(res);
        });
        let send_result = sent_rx.recv_timeout(Duration::from_secs(10));
        let entered_deadline = std::time::Instant::now() + Duration::from_secs(10);
        // Wait until the `spawn_blocking` closure is actively running on a
        // blocking thread (not merely queued with an incremented `Arc` count),
        // so `cancel()`'s `AbortOnDrop` cannot abort it before it starts.
        let entered_conversion = if send_result.as_ref().is_ok_and(Result::is_ok) {
            loop {
                if window
                    .blocking_conversions_started
                    .load(std::sync::atomic::Ordering::Acquire)
                    > baseline_conversions
                {
                    break true;
                }
                if std::time::Instant::now() >= entered_deadline {
                    break false;
                }
                std::thread::yield_now();
            }
        } else {
            false
        };
        let phase_result = if entered_conversion {
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let race_window = Arc::clone(&window);
            let _race_task = rt.spawn(async move {
                let w_a = Arc::clone(&race_window);
                let w_b = Arc::clone(&race_window);
                let cancel_a = tokio::spawn(async move { w_a.cancel().await });
                let cancel_b = tokio::spawn(async move { w_b.cancel().await });
                // Wait until `cancel()` has closed the subscription and dropped
                // the receiver, then verify both `cancel()` tasks are still
                // waiting on the in-flight conversion without occupying the
                // remaining blocking thread.
                let next_res = next_task.await.unwrap();
                let probe = tokio::task::spawn_blocking(|| 42u32).await.unwrap();
                let a_finished = cancel_a.is_finished();
                let b_finished = cancel_b.is_finished();
                let strong_count = Arc::strong_count(&race_window.conversion_cache);
                let _ = done_tx.send((
                    next_res,
                    probe,
                    a_finished,
                    b_finished,
                    strong_count,
                    cancel_a,
                    cancel_b,
                ));
            });
            Some(done_rx.recv_timeout(Duration::from_secs(10)))
        } else {
            None
        };
        drop(cache_guard);
        send_result
            .expect("send_message completed while conversion cache was held")
            .expect("send_message succeeded");
        assert!(
            entered_conversion,
            "next() entered spawn_blocking conversion"
        );
        let (next_res, probe, a_finished, b_finished, strong_count, cancel_a, cancel_b) =
            phase_result
                .unwrap()
                .expect("overlapping cancel() calls must not park blocking threads or sole worker");
        assert!(next_res.unwrap().is_none());
        assert!(!a_finished, "cancel_a must wait for conversion");
        assert!(!b_finished, "cancel_b must wait for conversion");
        assert_eq!(
            strong_count, 2,
            "overlapping cancel() calls must not spawn blocking cleanup tasks while conversion holds the permit"
        );
        assert_eq!(probe, 42);
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), cancel_a)
                .await
                .expect("cancel_a completed after conversion released")
                .unwrap();
            tokio::time::timeout(Duration::from_secs(10), cancel_b)
                .await
                .expect("cancel_b completed after conversion released")
                .unwrap();
            runtime.shutdown_and_close().await.unwrap();
        });
    }

    /// Regression: cancelling or timing out `open_with_cache` while the initial
    /// snapshot conversion is still blocked on the blocking pool must close the
    /// native conversation window handle and stop its actor immediately, BEFORE
    /// the blocked conversion finishes (`mdk#4625`).
    #[test]
    fn cancelled_open_closes_native_window_while_conversion_is_blocked() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(2)
            .thread_stack_size(8 * 1024 * 1024)
            .enable_all()
            .build()
            .unwrap();
        let (relay, _dir, _app, runtime, inner) = rt.block_on(async {
            let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
            let relay_url = relay.url().await.to_string();
            let dir = tempfile::tempdir().unwrap();
            marmot_account::AccountHome::open(dir.path())
                .create_account("alice")
                .unwrap();
            let app = marmot_app::MarmotApp::with_relay(dir.path(), &relay_url);
            let mut client = app.client("alice").await.unwrap();
            let group = client
                .create_group("cancel-open-blocked", &[])
                .await
                .unwrap()
                .operation
                .expect("created group");
            drop(client);
            let runtime = app.runtime();
            runtime.reconcile_accounts().await.unwrap();
            let inner = runtime
                .open_conversation_window(
                    "alice",
                    &group,
                    marmot_app::ConversationOpenQuery {
                        target: marmot_app::ConversationOpenTarget::Latest,
                        limit: 10,
                    },
                )
                .await
                .unwrap();
            (relay, dir, app, runtime, inner)
        });
        let _ = &relay;
        let native_handle = inner.window_handle();
        let revision = inner.snapshot.revision.clone();
        let conversion_cache = Arc::new(StdMutex::new(ConversationConversionCache::default()));
        let blocking_conversions_started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cache_guard = conversion_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let cache_for_open = Arc::clone(&conversion_cache);
        let started_for_open = Arc::clone(&blocking_conversions_started);
        let open_task = rt.spawn(async move {
            ConversationWindowSubscription::open_with_cache(inner, cache_for_open, started_for_open)
                .await
        });

        // Wait until `open_with_cache`'s blocking conversion closure is actively
        // running on a blocking thread (not merely queued).
        let entered_deadline = std::time::Instant::now() + Duration::from_secs(10);
        let entered_conversion = loop {
            if blocking_conversions_started.load(std::sync::atomic::Ordering::Acquire) >= 1 {
                break true;
            }
            if std::time::Instant::now() >= entered_deadline {
                break false;
            }
            std::thread::yield_now();
        };

        // Cancel the opening future while STILL holding `cache_guard`, and
        // verify the native handle closes BEFORE conversion is released.
        let closed_result = if entered_conversion {
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let handle_for_wait = native_handle.clone();
            let rev_for_cmd = revision.clone();
            let _cancel_driver = rt.spawn(async move {
                open_task.abort();
                let _ = open_task.await;
                handle_for_wait.wait_for_closed().await;
                let cmd_res = handle_for_wait.return_to_latest(&rev_for_cmd).await;
                let _ = done_tx.send(cmd_res);
            });
            Some(done_rx.recv_timeout(Duration::from_secs(10)))
        } else {
            open_task.abort();
            None
        };

        // Always release the conversion guard before asserting so a regression
        // cannot hang runtime teardown.
        drop(cache_guard);

        assert!(
            entered_conversion,
            "open_with_cache must enter spawn_blocking conversion"
        );
        let cmd_res = closed_result.unwrap().expect(
            "cancelling open_with_cache must close native window handle before conversion releases",
        );
        assert!(
            matches!(cmd_res, Err(marmot_app::ConversationWindowError::Closed)),
            "native window handle must reject commands as Closed immediately after cancelled open, got {cmd_res:?}"
        );
        rt.block_on(async {
            runtime.shutdown_and_close().await.unwrap();
        });
    }
}
