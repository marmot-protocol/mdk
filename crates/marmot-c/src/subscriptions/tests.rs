use crate::subscriptions::*;
use crate::{MarmotClient, MarmotStatus, block_on_handle, ffi_guard};
use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
#[path = "tests/chat_window.rs"]
mod chat_window;
#[path = "tests/conversation_window.rs"]
mod conversation_window;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("build test runtime")
}

#[test]
fn block_next_ok_closed_and_timeout() {
    let rt = runtime();
    let core = SubscriptionCore::new(rt.handle().clone());
    assert_eq!(core.block_next(0, async { Some(42u32) }), Ok(Some(42)));
    assert_eq!(core.block_next::<u32>(0, async { None }), Ok(None));
    assert_eq!(
        core.block_next::<u32>(10, std::future::pending()),
        Err(MarmotStatus::Timeout)
    );
}

#[test]
fn install_reserves_slot_before_spawning() {
    let rt = runtime();
    let core = SubscriptionCore::new(rt.handle().clone());

    assert_eq!(
        core.install(|handle| handle.spawn(std::future::pending::<()>())),
        MarmotStatus::Ok
    );

    // A second install must be rejected AND must not run its spawn
    // closure (the whole point of reserving before spawning).
    let spawned = AtomicBool::new(false);
    let second = core.install(|handle| {
        spawned.store(true, Ordering::SeqCst);
        handle.spawn(async {})
    });
    assert_eq!(second, MarmotStatus::Runtime);
    assert!(!spawned.load(Ordering::SeqCst));

    core.clear();
    assert_eq!(
        core.install(|handle| handle.spawn(std::future::pending::<()>())),
        MarmotStatus::Ok
    );
    core.clear();
}

#[cfg(feature = "alloc-audit")]
mod callback_lifetime_tests {
    use super::*;
    use crate::memory::audit;
    use crate::types::directory::MarmotUserSearchUpdate;
    use marmot_ffi_runtime::spawn_stream;
    use marmot_uniffi::conversions::{
        MatchQualityFfi, MatchedFieldFfi, SearchUpdateTriggerFfi, UserDirectorySearchResultFfi,
        UserProfileMetadataFfi, UserSearchUpdateFfi,
    };
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc as sync_channel;
    use std::time::Duration;

    struct HeldCallback {
        entered: sync_channel::Sender<(bool, i64)>,
        release: StdMutex<sync_channel::Receiver<()>>,
        terminals: AtomicUsize,
    }
    unsafe extern "C" fn held_callback(item: *const MarmotUserSearchUpdate, data: *mut c_void) {
        let state = unsafe { &*(data as *const HeldCallback) };
        if item.is_null() {
            state.terminals.fetch_add(1, Ordering::SeqCst);
            return;
        }
        let item = unsafe { &*item };
        let trigger_matches = match &item.trigger {
            crate::types::directory::MarmotSearchUpdateTrigger::Error { message } => {
                !message.is_null()
                    && unsafe { std::ffi::CStr::from_ptr(*message) }.to_bytes() == b"callback-error"
            }
            _ => false,
        };
        let profile_matches = if item.new_results_len == 1 && !item.new_results.is_null() {
            let row = unsafe { &*item.new_results };
            if row.profile.is_null() {
                false
            } else {
                let profile = unsafe { &*row.profile };
                !profile.name.is_null()
                    && unsafe { std::ffi::CStr::from_ptr(profile.name) }.to_bytes()
                        == b"callback-profile"
            }
        } else {
            false
        };
        // No assertion may unwind through this extern-C callback. Return
        // observations to the host, which releases it before asserting.
        let _ = state.entered.send((
            trigger_matches && profile_matches,
            audit::live_allocations_from_callback(),
        ));
        if let Ok(release) = state.release.lock() {
            let _ = release.recv();
        }
    }

    fn nested_update() -> UserSearchUpdateFfi {
        UserSearchUpdateFfi {
            trigger: SearchUpdateTriggerFfi::Error {
                message: "callback-error".into(),
            },
            new_results: vec![UserDirectorySearchResultFfi {
                account_id_hex: "11".repeat(32),
                npub: "npub1callback".into(),
                radius: 1,
                is_followed_by_searcher: true,
                matched_field: MatchedFieldFfi::Name,
                match_quality: MatchQualityFfi::Exact,
                provider_rank: None,
                profile: Some(UserProfileMetadataFfi {
                    name: Some("callback-profile".into()),
                    ..Default::default()
                }),
            }],
            updated_results: vec![],
            total_result_count: 1,
        }
    }

    #[test]
    fn callback_borrows_nested_mirror_until_return_then_frees_and_closes_once() {
        let _serial = audit::test_lock();
        let before = audit::live_allocations();
        let rt = runtime();
        let (entered_tx, entered_rx) = sync_channel::channel();
        let (release_tx, release_rx) = sync_channel::channel();
        let mut state = Box::new(HeldCallback {
            entered: entered_tx,
            release: StdMutex::new(release_rx),
            terminals: AtomicUsize::new(0),
        });
        let (send, receive) = tokio::sync::mpsc::channel(1);
        let receive = Arc::new(tokio::sync::Mutex::new(receive));
        let ctx = CallbackCtx((&mut *state as *mut HeldCallback).cast());
        let mut pump = unsafe {
            spawn_stream(
                rt.handle(),
                move |item, _: MarmotStatus| held_callback(item, ctx.user_data()),
                move || {
                    let receive = Arc::clone(&receive);
                    async move { Ok(receive.lock().await.recv().await) }
                },
            )
        };
        send.blocking_send(nested_update()).unwrap();
        let entered = entered_rx.recv_timeout(Duration::from_secs(5));
        let while_borrowed = audit::live_allocations();
        // Always release the actual callback and close its actual channel
        // before assertions, including under a deliberately broken owner.
        let _ = release_tx.send(());
        drop(send);
        let joined =
            rt.block_on(async { tokio::time::timeout(Duration::from_secs(5), &mut pump).await });
        if joined.is_err() {
            pump.abort();
            let _ = rt
                .block_on(async { tokio::time::timeout(Duration::from_secs(5), &mut pump).await });
        }
        if !pump.is_finished() {
            // Keep user_data alive if unexpected broken code cannot quiesce.
            std::mem::forget(state);
            panic!("callback task did not finish after cleanup");
        }
        let (payload_matches, during) = entered.expect("actual callback entry");
        joined
            .expect("natural close completes")
            .expect("callback task did not panic");
        assert!(
            payload_matches,
            "callback borrows the actual nested payload"
        );
        assert!(
            during > before,
            "the callback owns live nested C allocations"
        );
        assert_eq!(
            while_borrowed, during,
            "borrowed allocations remain live until callback return"
        );
        assert_eq!(state.terminals.load(Ordering::SeqCst), 1);
        assert_eq!(
            audit::live_allocations(),
            before,
            "pump deep-frees after callback return"
        );
    }

    #[test]
    fn clearing_inflight_callback_returns_before_its_borrow_and_task_end() {
        let _serial = audit::test_lock();
        let before = audit::live_allocations();
        let rt = runtime();
        let core = Arc::new(SubscriptionCore::new(rt.handle().clone()));
        let (entered_tx, entered_rx) = sync_channel::channel();
        let (release_tx, release_rx) = sync_channel::channel();
        let (cleared_tx, cleared_rx) = sync_channel::channel();
        let mut state = Box::new(HeldCallback {
            entered: entered_tx,
            release: StdMutex::new(release_rx),
            terminals: AtomicUsize::new(0),
        });
        let (send, receive) = tokio::sync::mpsc::channel(1);
        let receive = Arc::new(tokio::sync::Mutex::new(receive));
        let ctx = CallbackCtx((&mut *state as *mut HeldCallback).cast());
        let mut abort = None;
        assert_eq!(
            core.install(|handle| {
                let pump = unsafe {
                    spawn_stream(
                        handle,
                        move |item, _: MarmotStatus| held_callback(item, ctx.user_data()),
                        move || {
                            let receive = Arc::clone(&receive);
                            async move { Ok(receive.lock().await.recv().await) }
                        },
                    )
                };
                abort = Some(pump.abort_handle());
                pump
            }),
            MarmotStatus::Ok
        );
        let abort = abort.unwrap();
        send.blocking_send(nested_update()).unwrap();
        let entered = entered_rx.recv_timeout(Duration::from_secs(5));
        let clearer_core = Arc::clone(&core);
        // A faulty blocking clear must not prevent releasing the held callback.
        let clearer = std::thread::spawn(move || {
            clearer_core.clear();
            let _ = cleared_tx.send(());
        });
        let cleared_while_held = cleared_rx.recv_timeout(Duration::from_secs(5));
        let while_held = audit::live_allocations();
        let finished_while_held = abort.is_finished();
        let terminal_while_held = state.terminals.load(Ordering::SeqCst);
        // No assertion can strand the C callback or reclaim its context early.
        let _ = release_tx.send(());
        let finished = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !abort.is_finished() {
                    tokio::task::yield_now().await;
                }
            })
            .await
        });
        if finished.is_err() {
            abort.abort();
            let _ = rt.block_on(async {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !abort.is_finished() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
            });
        }
        if !abort.is_finished() {
            std::mem::forget(state);
            panic!("inflight callback did not quiesce after cleanup");
        }
        clearer
            .join()
            .expect("host clear caller completes after cleanup");
        let (payload_matches, during) = entered.expect("actual callback entry");
        cleared_while_held.expect("clear returns while the existing callback is held");
        assert!(
            payload_matches,
            "callback borrows the actual nested payload"
        );
        assert!(
            during > before,
            "nested allocations are live on callback entry"
        );
        assert_eq!(while_held, during, "clear does not end an existing borrow");
        assert!(
            !finished_while_held,
            "clear return is not callback task completion"
        );
        assert_eq!(terminal_while_held, 0);
        finished.expect("cancellation completes after the callback returns");
        assert_eq!(
            state.terminals.load(Ordering::SeqCst),
            0,
            "abort has no terminal NULL callback"
        );
        assert_eq!(
            audit::live_allocations(),
            before,
            "inflight mirror is freed after callback return"
        );
        drop(send);
    }

    struct PendingCallback {
        calls: AtomicUsize,
        terminals: AtomicUsize,
    }
    unsafe extern "C" fn pending_callback(item: *const MarmotUserSearchUpdate, data: *mut c_void) {
        let state = unsafe { &*(data as *const PendingCallback) };
        state.calls.fetch_add(1, Ordering::SeqCst);
        if item.is_null() {
            state.terminals.fetch_add(1, Ordering::SeqCst);
        }
    }
    struct DropNotice(sync_channel::Sender<()>);
    impl Drop for DropNotice {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    #[test]
    fn clearing_callback_drops_pending_read_without_a_terminal_callback() {
        let _serial = audit::test_lock();
        let before = audit::live_allocations();
        let rt = runtime();
        let core = SubscriptionCore::new(rt.handle().clone());
        let (entered_tx, entered_rx) = sync_channel::channel();
        let (dropped_tx, dropped_rx) = sync_channel::channel();
        let (send, receive) = tokio::sync::mpsc::channel::<UserSearchUpdateFfi>(1);
        let receive = Arc::new(tokio::sync::Mutex::new(receive));
        let mut state = Box::new(PendingCallback {
            calls: AtomicUsize::new(0),
            terminals: AtomicUsize::new(0),
        });
        let ctx = CallbackCtx((&mut *state as *mut PendingCallback).cast());
        let mut abort = None;
        assert_eq!(
            core.install(|handle| {
                let pump = unsafe {
                    spawn_stream(
                        handle,
                        move |item, _: MarmotStatus| pending_callback(item, ctx.user_data()),
                        move || {
                            let receive = Arc::clone(&receive);
                            let entered = entered_tx.clone();
                            let dropped = dropped_tx.clone();
                            async move {
                                let _drop_notice = DropNotice(dropped);
                                let mut receive = receive.lock().await;
                                let next = receive.recv();
                                tokio::pin!(next);
                                let mut observed_pending = false;
                                Ok(std::future::poll_fn(|context| {
                                    let result = next.as_mut().poll(context);
                                    if result.is_pending() && !observed_pending {
                                        observed_pending = true;
                                        let _ = entered.send(());
                                    }
                                    result
                                })
                                .await)
                            }
                        },
                    )
                };
                abort = Some(pump.abort_handle());
                pump
            }),
            MarmotStatus::Ok
        );
        let abort = abort.unwrap();
        let entered = entered_rx.recv_timeout(Duration::from_secs(5));
        // The real channel is empty and its sender remains alive: the
        // receive has returned Pending and cannot complete naturally. clear requests abort.
        core.clear();
        let dropped = dropped_rx.recv_timeout(Duration::from_secs(5));
        let finished = rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !abort.is_finished() {
                    tokio::task::yield_now().await;
                }
            })
            .await
        });
        if finished.is_err() {
            abort.abort();
            let _ = rt.block_on(async {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !abort.is_finished() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
            });
        }
        if !abort.is_finished() {
            std::mem::forget(state);
            panic!("pending callback task did not finish after cleanup");
        }
        entered.expect("the real channel receive actually returned Pending");
        dropped.expect("clear drops the entered read future");
        finished.expect("abort completion is separately observed");
        assert_eq!(state.calls.load(Ordering::SeqCst), 0);
        assert_eq!(state.terminals.load(Ordering::SeqCst), 0);
        assert_eq!(audit::live_allocations(), before);
        drop(send);
    }
}
