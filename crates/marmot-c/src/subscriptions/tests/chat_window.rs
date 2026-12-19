use super::*;
use crate::types::chat_window::*;
use marmot_uniffi::{Marmot, MarmotKitError, SecretStore};
use std::{collections::HashMap, ffi::CString, ptr, sync::Mutex};
#[derive(Default)]
struct Store(Mutex<HashMap<String, String>>);
impl SecretStore for Store {
    fn has_secret_for_label(&self, label: String) -> Result<bool, MarmotKitError> {
        Ok(self.0.lock().unwrap().contains_key(&label))
    }
    fn has_secret_for_account_id(&self, _: String) -> Result<bool, MarmotKitError> {
        Ok(false)
    }
    fn write_secret(&self, label: String, _: String, secret: String) -> Result<(), MarmotKitError> {
        self.0.lock().unwrap().insert(label, secret);
        Ok(())
    }
    fn load_secret(&self, label: String, _: String) -> Result<String, MarmotKitError> {
        self.0
            .lock()
            .unwrap()
            .get(&label)
            .cloned()
            .ok_or(MarmotKitError::SecretNotFound {
                details: "test".into(),
            })
    }
    fn remove_secret(&self, label: String, _: String) -> Result<(), MarmotKitError> {
        self.0.lock().unwrap().remove(&label);
        Ok(())
    }
}
#[test]
fn c_screen_handles_preflight_timeout_concurrent_commands_and_close() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    // Declare the host context before the client so it outlives the callback runtime on failure.
    let (closed_tx, closed_rx) = std::sync::mpsc::channel::<(MarmotStatus, bool)>();
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let relay = rt
        .block_on(nostr_sdk::local_relay::MockRelay::run())
        .unwrap();
    let url = rt.block_on(relay.url()).to_string();
    let kit = Marmot::new_with_options(
        dir.path().to_str().unwrap().into(),
        vec![url.clone()],
        marmot_uniffi::RelayPolicyFfi::AllowLoopback,
        Some(Arc::new(Store::default())),
        marmot_uniffi::marmot_deployment_white_noise(),
    )
    .unwrap();
    let client = MarmotClient {
        runtime: rt,
        marmot: kit,
    };
    let account = client
        .block_on(
            client
                .marmot
                .create_identity(vec![url.clone()], vec![url], Vec::new()),
        )
        .unwrap()
        .account_id_hex;
    for name in ["One", "Two"] {
        client
            .block_on(
                client
                    .marmot
                    .create_group(account.clone(), name.into(), vec![], None),
            )
            .unwrap();
    }
    let account = CString::new(account).unwrap();
    unsafe {
        let mut summary = ptr::null_mut();
        assert_eq!(
            marmot_subscribe_account_attention(&client, &mut summary),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_account_attention_subscription_snapshot(summary, ptr::null_mut()),
            MarmotStatus::NullPointer
        );
        let mut totals = ptr::null_mut();
        assert_eq!(
            marmot_account_attention_subscription_snapshot(summary, &mut totals),
            MarmotStatus::Ok
        );
        assert_eq!((*totals).accounts_len, 1);
        marmot_account_attention_snapshot_free(totals);
        assert_eq!(
            marmot_account_attention_subscription_snapshot(summary, &mut totals),
            MarmotStatus::Closed
        );
        assert!(totals.is_null());
        assert_eq!(
            marmot_account_attention_subscription_next(summary, 5, &mut totals),
            MarmotStatus::Timeout
        );
        assert!(totals.is_null());
        let mut window = ptr::null_mut();
        assert_eq!(
            marmot_open_chat_list_window(&client, account.as_ptr(), 99, ptr::null(), &mut window),
            MarmotStatus::InvalidArgument
        );
        assert!(window.is_null());
        assert_eq!(
            marmot_open_chat_list_window(&client, account.as_ptr(), 0, &0, &mut window),
            MarmotStatus::ChatWindowInvalidLimit
        );
        assert!(window.is_null());
        assert_eq!(
            marmot_open_chat_list_window(&client, account.as_ptr(), 0, &1, &mut window),
            MarmotStatus::Ok
        );
        let mut snapshot = ptr::null_mut();
        assert_eq!(
            marmot_chat_list_window_subscription_snapshot(window, ptr::null_mut()),
            MarmotStatus::NullPointer
        );
        assert_eq!(
            marmot_chat_list_window_subscription_snapshot(window, &mut snapshot),
            MarmotStatus::Ok
        );
        assert_eq!((*snapshot).rows_len, 1);
        let sequence = (*snapshot).sequence;
        marmot_chat_list_window_snapshot_free(snapshot);
        assert_eq!(
            marmot_chat_list_window_subscription_next(window, 5, &mut snapshot),
            MarmotStatus::Timeout
        );
        assert!(snapshot.is_null());
        assert_eq!(
            marmot_chat_list_window_subscription_page(window, sequence, 0, 1, ptr::null_mut()),
            MarmotStatus::NullPointer
        );
        let sub = &*window;
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let mut update = ptr::null_mut();
                let status = marmot_chat_list_window_subscription_next(sub, 5_000, &mut update);
                assert_eq!(status, MarmotStatus::Ok);
                let sequence = (*update).sequence;
                marmot_chat_list_window_snapshot_free(update);
                sequence
            });
            assert_eq!(
                marmot_chat_list_window_subscription_page(sub, sequence, 0, 1, &mut snapshot),
                MarmotStatus::Ok
            );
            assert_eq!((*snapshot).rows_len, 2);
            assert_eq!(waiter.join().unwrap(), (*snapshot).sequence);
        });
        marmot_chat_list_window_snapshot_free(snapshot);
        assert_eq!(
            marmot_chat_list_window_subscription_page(window, sequence, 0, 1, &mut snapshot),
            MarmotStatus::ChatWindowStale
        );
        assert!(snapshot.is_null());
        unsafe extern "C" fn on_relay(
            item: *const crate::types::relay::MarmotRelayLivenessList,
            status: MarmotStatus,
            data: *mut c_void,
        ) {
            if status != MarmotStatus::Ok || item.is_null() {
                let tx = unsafe { &*data.cast::<std::sync::mpsc::Sender<(MarmotStatus, bool)>>() };
                let result = ffi_guard(|| {
                    block_on_handle(&tokio::runtime::Handle::current(), async { status })
                });
                let _ = tx.send((result, item.is_null()));
            }
        }
        let mut relays = ptr::null_mut();
        assert_eq!(
            marmot_subscribe_relay_liveness(&client, account.as_ptr(), &mut relays),
            MarmotStatus::Ok
        );
        let data = (&raw const closed_tx).cast_mut().cast();
        assert_eq!(
            marmot_relay_liveness_subscription_set_callback(relays, None, data),
            MarmotStatus::NullPointer
        );
        assert_eq!(
            crate::status::take_last_error().as_deref(),
            Some("callback function pointer was NULL")
        );
        assert_eq!(
            marmot_relay_liveness_subscription_set_callback(relays, Some(on_relay), data),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_relay_liveness_subscription_set_callback(relays, Some(on_relay), data),
            MarmotStatus::Runtime
        );
        assert_eq!(
            marmot_relay_liveness_subscription_cancel(relays),
            MarmotStatus::Ok
        );
        assert_eq!(
            closed_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            (MarmotStatus::Closed, true)
        );
        marmot_relay_liveness_subscription_free(relays);
        client.block_on(client.marmot.shutdown_and_close()).unwrap();
        assert_eq!(
            marmot_chat_list_window_subscription_next(window, 100, &mut snapshot),
            MarmotStatus::Closed
        );
        assert_eq!(
            marmot_account_attention_subscription_next(summary, 100, &mut totals),
            MarmotStatus::Closed
        );
        marmot_chat_list_window_subscription_free(window);
        marmot_account_attention_subscription_free(summary);
        marmot_chat_list_window_subscription_free(ptr::null_mut());
        marmot_account_attention_subscription_free(ptr::null_mut());
    }
    drop(relay);
    drop(client);
    // Clear owned error-detail storage used by these deliberate rejection tests.
    let _ = crate::status::take_last_error();
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}
/// A borrowed node array reaches the same filter for the window, select
/// all and revalidation; malformed arrays are refused before any read.
#[test]
fn c_filtered_query_node_arrays_reach_window_ids_and_revalidation() {
    use crate::commands::{marmot_chat_list_query_ids, marmot_revalidate_chat_list_query_ids};
    use crate::types::common::{MarmotStringList, marmot_string_list_free};
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let relay = rt
        .block_on(nostr_sdk::local_relay::MockRelay::run())
        .unwrap();
    let url = rt.block_on(relay.url()).to_string();
    let kit = Marmot::new_with_options(
        dir.path().to_str().unwrap().into(),
        vec![url.clone()],
        marmot_uniffi::RelayPolicyFfi::AllowLoopback,
        Some(Arc::new(Store::default())),
        marmot_uniffi::marmot_deployment_white_noise(),
    )
    .unwrap();
    let client = MarmotClient {
        runtime: rt,
        marmot: kit,
    };
    let account = client
        .block_on(
            client
                .marmot
                .create_identity(vec![url.clone()], vec![url], Vec::new()),
        )
        .unwrap()
        .account_id_hex;
    let groups = ["One", "Two"].map(|name| {
        client
            .block_on(
                client
                    .marmot
                    .create_group(account.clone(), name.into(), vec![], None),
            )
            .unwrap()
            .group_id_hex
            .expect("creator-only group")
    });
    client
        .marmot
        .set_chat_manually_unread(account.clone(), groups[0].clone(), true)
        .unwrap();
    let account = CString::new(account).unwrap();
    let strings = |list: *mut MarmotStringList| unsafe {
        let values = (0..(*list).len)
            .map(|i| {
                std::ffi::CStr::from_ptr(*(*list).items.add(i))
                    .to_str()
                    .unwrap()
                    .to_owned()
            })
            .collect::<Vec<_>>();
        marmot_string_list_free(list);
        values
    };
    // Child index arrays the nodes point into; `'static` so they outlive every call.
    const CHILD: &[u32] = &[1];
    const CHILD_TWICE: &[u32] = &[1, 1];
    let node = |kind: MarmotChatListFilterNodeKind, condition: u32, children: &'static [u32]| {
        MarmotChatListFilterNode {
            kind: kind as u32,
            condition,
            children: if children.is_empty() {
                ptr::null()
            } else {
                children.as_ptr()
            },
            children_len: children.len(),
            group_ids: ptr::null(),
            group_ids_len: 0,
            text: ptr::null(),
        }
    };
    let not_unread = [
        node(MarmotChatListFilterNodeKind::Not, 0, CHILD),
        node(
            MarmotChatListFilterNodeKind::Condition,
            MarmotChatListCondition::ManualUnread as u32,
            &[],
        ),
    ];
    let query = MarmotChatListViewQuery {
        view: MarmotChatListView::Chats as u32,
        filter: not_unread.as_ptr(),
        filter_len: not_unread.len(),
    };
    unsafe {
        let mut window = ptr::null_mut();
        assert_eq!(
            marmot_open_chat_list_query_window(
                &client,
                account.as_ptr(),
                &query,
                ptr::null(),
                &mut window
            ),
            MarmotStatus::Ok
        );
        let mut snapshot = ptr::null_mut();
        assert_eq!(
            marmot_chat_list_window_subscription_snapshot(window, &mut snapshot),
            MarmotStatus::Ok
        );
        assert_eq!((*snapshot).rows_len, 1);
        marmot_chat_list_window_snapshot_free(snapshot);
        marmot_chat_list_window_subscription_free(window);
        let mut list = ptr::null_mut();
        assert_eq!(
            marmot_chat_list_query_ids(&client, account.as_ptr(), &query, &mut list),
            MarmotStatus::Ok
        );
        assert_eq!(strings(list), [groups[1].clone()]);
        let selected = groups.clone().map(|id| CString::new(id).unwrap());
        let selected = selected.iter().map(|id| id.as_ptr()).collect::<Vec<_>>();
        assert_eq!(
            marmot_revalidate_chat_list_query_ids(
                &client,
                account.as_ptr(),
                &query,
                selected.as_ptr(),
                selected.len(),
                &mut list
            ),
            MarmotStatus::Ok
        );
        assert_eq!(strings(list), [groups[1].clone()]);
        // A NOT node needs exactly one child; discriminants are range-checked.
        for nodes in [
            [
                node(MarmotChatListFilterNodeKind::Not, 0, CHILD_TWICE),
                node(MarmotChatListFilterNodeKind::Condition, 0, &[]),
            ],
            [
                node(MarmotChatListFilterNodeKind::Not, 0, CHILD),
                node(MarmotChatListFilterNodeKind::Condition, 99, &[]),
            ],
        ] {
            let query = MarmotChatListViewQuery {
                filter: nodes.as_ptr(),
                ..query
            };
            assert_eq!(
                marmot_chat_list_query_ids(&client, account.as_ptr(), &query, &mut list),
                MarmotStatus::InvalidArgument
            );
            assert!(list.is_null());
        }
        let shared = [
            node(MarmotChatListFilterNodeKind::All, 0, CHILD_TWICE),
            node(MarmotChatListFilterNodeKind::Condition, 0, &[]),
        ];
        assert_eq!(
            marmot_open_chat_list_query_window(
                &client,
                account.as_ptr(),
                &MarmotChatListViewQuery {
                    filter: shared.as_ptr(),
                    ..query
                },
                ptr::null(),
                &mut window
            ),
            MarmotStatus::InvalidChatListQuery
        );
        assert!(window.is_null());
        // A TEXT node reads `text`, trimmed and lowercased; it is required.
        let search = CString::new(" oNE ").unwrap();
        let mut text_node = [node(MarmotChatListFilterNodeKind::Text, 0, &[])];
        text_node[0].text = search.as_ptr();
        let text_query = MarmotChatListViewQuery {
            filter: text_node.as_ptr(),
            filter_len: text_node.len(),
            ..query
        };
        assert_eq!(
            marmot_chat_list_query_ids(&client, account.as_ptr(), &text_query, &mut list),
            MarmotStatus::Ok
        );
        assert_eq!(strings(list), [groups[0].clone()]);
        let null_text = [node(MarmotChatListFilterNodeKind::Text, 0, &[])];
        let null_query = MarmotChatListViewQuery {
            filter: null_text.as_ptr(),
            ..text_query
        };
        assert_eq!(
            marmot_chat_list_query_ids(&client, account.as_ptr(), &null_query, &mut list),
            MarmotStatus::NullPointer
        );
        assert!(list.is_null());
        // A MESSAGE_TEXT node reads `text` too. Query IDs accept it; a
        // window refuses it, naming the reason.
        client
            .block_on(client.marmot.send_text(
                account.to_str().unwrap().into(),
                groups[1].clone(),
                "Pizza on Friday".into(),
            ))
            .unwrap();
        let message_search = CString::new(" PIZZA ").unwrap();
        let mut message_node = [node(MarmotChatListFilterNodeKind::MessageText, 0, &[])];
        message_node[0].text = message_search.as_ptr();
        let message_query = MarmotChatListViewQuery {
            filter: message_node.as_ptr(),
            filter_len: message_node.len(),
            ..query
        };
        assert_eq!(
            marmot_chat_list_query_ids(&client, account.as_ptr(), &message_query, &mut list),
            MarmotStatus::Ok
        );
        assert_eq!(strings(list), [groups[1].clone()]);
        assert_eq!(
            marmot_open_chat_list_query_window(
                &client,
                account.as_ptr(),
                &message_query,
                ptr::null(),
                &mut window
            ),
            MarmotStatus::InvalidChatListQuery
        );
        assert!(window.is_null());
        assert!(
            crate::status::take_last_error()
                .is_some_and(|detail| detail.contains("message_text_in_window"))
        );
        assert_eq!(
            marmot_chat_list_query_ids(&client, account.as_ptr(), ptr::null(), &mut list),
            MarmotStatus::NullPointer
        );
    }
    client.block_on(client.marmot.shutdown_and_close()).unwrap();
    drop(relay);
    drop(client);
    let _ = crate::status::take_last_error();
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}
#[test]
fn c_conversation_window_ownership_timeout_and_revision_operations() {
    use crate::types::conversation_window::*;
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let relay = rt
        .block_on(nostr_sdk::local_relay::MockRelay::run())
        .unwrap();
    let url = rt.block_on(relay.url()).to_string();
    let kit = Marmot::new_with_options(
        dir.path().to_str().unwrap().into(),
        vec![url.clone()],
        marmot_uniffi::RelayPolicyFfi::AllowLoopback,
        Some(Arc::new(Store::default())),
        marmot_uniffi::marmot_deployment_white_noise(),
    )
    .unwrap();
    let client = MarmotClient {
        runtime: rt,
        marmot: kit,
    };
    let account = client
        .block_on(
            client
                .marmot
                .create_identity(vec![url.clone()], vec![url], Vec::new()),
        )
        .unwrap()
        .account_id_hex;
    let group = client
        .block_on(client.marmot.create_group(
            account.clone(),
            "C conversation".into(),
            vec![],
            None,
        ))
        .unwrap()
        .group_id_hex
        .expect("selected members create a group");
    for i in 0..3 {
        client
            .block_on(client.marmot.send_text(
                account.clone(),
                group.clone(),
                format!("message {i}"),
            ))
            .unwrap();
    }
    let account = CString::new(account).unwrap();
    let group = CString::new(group).unwrap();
    unsafe {
        let mut window = ptr::null_mut();
        assert_eq!(
            marmot_open_conversation_window(
                &client,
                account.as_ptr(),
                group.as_ptr(),
                99,
                ptr::null(),
                ptr::null(),
                0,
                &mut window
            ),
            MarmotStatus::InvalidArgument
        );
        assert!(window.is_null());
        assert_eq!(
            marmot_open_conversation_window(
                &client,
                account.as_ptr(),
                group.as_ptr(),
                1,
                ptr::null(),
                &2,
                0,
                &mut window
            ),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_conversation_window_subscription_snapshot(window, ptr::null_mut()),
            MarmotStatus::NullPointer
        );
        let mut initial = ptr::null_mut();
        assert_eq!(
            marmot_conversation_window_subscription_snapshot(window, &mut initial),
            MarmotStatus::Ok
        );
        assert_eq!((*initial).messages_len, 2);
        let mut update = ptr::dangling_mut();
        let _ = crate::status::take_last_error();
        assert_eq!(
            marmot_conversation_window_subscription_page(window, ptr::null(), 0, 1, 0, &mut update),
            MarmotStatus::NullPointer
        );
        assert!(update.is_null());
        assert_eq!(crate::status::take_last_error(), None);
        let mut invalid = [0xffu8, 0];
        for (generation, status, detail) in [
            (
                ptr::null_mut(),
                MarmotStatus::NullPointer,
                "required string argument was NULL",
            ),
            (
                invalid.as_mut_ptr().cast(),
                MarmotStatus::InvalidUtf8,
                "string argument was not valid UTF-8",
            ),
        ] {
            let revision = MarmotConversationWindowRevision {
                generation,
                sequence: u64::MAX,
            };
            update = ptr::dangling_mut();
            assert_eq!(
                marmot_conversation_window_subscription_page(
                    window,
                    &revision,
                    0,
                    1,
                    0,
                    &mut update
                ),
                status
            );
            assert!(update.is_null());
            assert_eq!(crate::status::take_last_error().as_deref(), Some(detail));
        }
        // The initial local snapshot may precede the authority upgrade.
        // Install that replacement before asserting quiet command/revision
        // behavior, as a native consumer must do for any live update.
        while !(*initial).header.has_epoch {
            assert!(!(*initial).header.capabilities.can_send);
            assert_eq!(
                marmot_conversation_window_subscription_next(window, 5000, &mut update),
                MarmotStatus::Ok
            );
            marmot_conversation_window_snapshot_free(initial);
            initial = update;
            update = ptr::null_mut();
        }
        assert!((*initial).header.capabilities.can_send);
        let missing = CString::new("00".repeat(32)).unwrap();
        match marmot_conversation_window_subscription_jump_to_message(
            window,
            &(*initial).revision,
            missing.as_ptr(),
            0,
            &mut update,
        ) {
            MarmotStatus::ConversationWindowMessageNotRetained => {
                assert!(update.is_null());
                // The failed jump neither closes nor advances this window: same-revision
                // paging below still succeeds and its stream echo remains available.
                assert_eq!(
                    marmot_conversation_window_subscription_next(window, 10, &mut update),
                    MarmotStatus::Timeout
                );
                assert!(update.is_null());
            }
            MarmotStatus::ConversationWindowNotReady => {
                // The runtime kept the accepted jump and retries it in the background:
                // consume its stream error, then wait for the restored 2-message snapshot.
                assert!(update.is_null());
                assert_eq!(
                    marmot_conversation_window_subscription_next(window, 5000, &mut update),
                    MarmotStatus::ConversationWindowMessageNotRetained
                );
                assert!(update.is_null());
                assert_eq!(
                    marmot_conversation_window_subscription_next(window, 5000, &mut update),
                    MarmotStatus::Ok
                );
                assert_eq!((*update).messages_len, 2);
                marmot_conversation_window_snapshot_free(initial);
                initial = update;
                update = ptr::null_mut();
            }
            other => panic!("unexpected jump_to_message status: {other:?}"),
        }
        assert_eq!(
            marmot_conversation_window_subscription_page(
                window,
                &(*initial).revision,
                0,
                1,
                0,
                ptr::null_mut()
            ),
            MarmotStatus::NullPointer
        );
        assert_eq!(
            marmot_conversation_window_subscription_page(
                window,
                &(*initial).revision,
                99,
                1,
                0,
                &mut update
            ),
            MarmotStatus::InvalidArgument
        );
        let sub = &*window;
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let mut received = ptr::null_mut();
                assert_eq!(
                    marmot_conversation_window_subscription_next(sub, 5000, &mut received),
                    MarmotStatus::Ok
                );
                let len = (*received).messages_len;
                let sequence = (*received).revision.sequence;
                marmot_conversation_window_snapshot_free(received);
                (len, sequence)
            });
            match marmot_conversation_window_subscription_page(
                sub,
                &(*initial).revision,
                0,
                1,
                0,
                &mut update,
            ) {
                MarmotStatus::Ok => {
                    assert_eq!((*update).messages_len, 3);
                    assert_eq!(waiter.join().unwrap(), (3, (*update).revision.sequence));
                    marmot_conversation_window_snapshot_free(update);
                    update = ptr::null_mut();
                }
                MarmotStatus::ConversationWindowNotReady => {
                    // The runtime kept the accepted page and publishes the
                    // expanded replacement through `next` once ready.
                    assert!(update.is_null());
                    let (len, sequence) = waiter.join().unwrap();
                    assert_eq!(len, 3);
                    assert!(sequence > (*initial).revision.sequence);
                }
                other => panic!("unexpected page status: {other:?}"),
            }
        });
        assert_eq!(
            marmot_conversation_window_subscription_return_to_latest(
                window,
                &(*initial).revision,
                0,
                &mut update
            ),
            MarmotStatus::ConversationWindowStale
        );
        assert!(update.is_null());
        // Borrow a token from the still-owned snapshot; free returned drafts independently.
        let attachment_id = c"missing";
        let mut found = 99;
        let mut bytes = ptr::dangling_mut();
        let mut bytes_len = 99;
        assert_eq!(
            marmot_message_draft_attachment_if_revision(
                &client,
                account.as_ptr(),
                (*initial).draft.revision,
                attachment_id.as_ptr(),
                &mut found,
                &mut bytes,
                &mut bytes_len,
            ),
            MarmotStatus::Ok
        );
        assert_eq!((found, bytes.is_null(), bytes_len), (0, true, 0));
        assert_eq!(
            marmot_message_draft_attachment_if_revision(
                &client,
                account.as_ptr(),
                (*initial).draft.revision,
                attachment_id.as_ptr(),
                &mut found,
                &mut bytes,
                ptr::null_mut(),
            ),
            MarmotStatus::NullPointer
        );
        let attachment = crate::types::draft::MarmotMessageDraftAttachmentInput {
            id: c"empty".as_ptr(),
            file_name: c"empty.txt".as_ptr(),
            media_type: c"text/plain".as_ptr(),
            plaintext: ptr::null(),
            plaintext_len: 0,
            dim: ptr::null(),
            thumbhash: ptr::null(),
            has_duration_seconds: 0,
            duration_seconds: 0.0,
            waveform_samples: ptr::null(),
            waveform_samples_len: 0,
        };
        let mut edited = ptr::null_mut();
        assert_eq!(
            marmot_save_message_draft_if_revision(
                &client,
                account.as_ptr(),
                (*initial).draft.revision,
                c"edited".as_ptr(),
                ptr::null(),
                &attachment,
                1,
                &mut edited,
            ),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_message_draft_attachment_if_revision(
                &client,
                account.as_ptr(),
                (*edited).revision,
                c"empty".as_ptr(),
                &mut found,
                &mut bytes,
                &mut bytes_len,
            ),
            MarmotStatus::Ok
        );
        assert_eq!((found, bytes_len), (1, 0));
        crate::marmot_bytes_free(bytes, bytes_len);
        found = 99;
        bytes = ptr::dangling_mut();
        bytes_len = 99;
        assert_eq!(
            marmot_message_draft_attachment_if_revision(
                &client,
                account.as_ptr(),
                (*initial).draft.revision,
                c"empty".as_ptr(),
                &mut found,
                &mut bytes,
                &mut bytes_len,
            ),
            MarmotStatus::MessageDraftRevisionConflict
        );
        assert_eq!((found, bytes.is_null(), bytes_len), (0, true, 0));
        // A file-backed attachment: staged from a host file, read in
        // chunks, kept by id through a save, and lent as a handoff.
        let source_dir = tempfile::tempdir().unwrap();
        let source = source_dir.path().join("clip.bin");
        std::fs::write(&source, b"file-backed body").unwrap();
        let source = CString::new(source.to_str().unwrap()).unwrap();
        let request = crate::types::draft::MarmotMessageDraftAttachmentFileRequest {
            id: c"clip".as_ptr(),
            source_path: source.as_ptr(),
            has_expected_size: 1,
            expected_size: 16,
            file_name: c"clip.bin".as_ptr(),
            media_type: c"application/octet-stream".as_ptr(),
            dim: ptr::null(),
            thumbhash: ptr::null(),
            has_duration_seconds: 0,
            duration_seconds: 0.0,
            waveform_samples: ptr::null(),
            waveform_samples_len: 0,
        };
        let mut control = ptr::null_mut();
        assert_eq!(
            crate::file_media::marmot_media_file_transfer_control_new(&mut control),
            MarmotStatus::Ok
        );
        let mut staged = ptr::null_mut();
        assert_eq!(
            marmot_stage_message_draft_attachment_file(
                &client,
                account.as_ptr(),
                (*edited).revision,
                &request,
                control,
                &mut staged,
            ),
            MarmotStatus::Ok
        );
        let draft = &*(*staged).draft;
        let staged_attachments =
            std::slice::from_raw_parts(draft.media_attachments, draft.media_attachments_len);
        assert_eq!(
            staged_attachments
                .iter()
                .map(|a| (a.plaintext_size, a.file_backed))
                .collect::<Vec<_>>(),
            [(0, false), (16, true)]
        );
        assert_eq!(
            marmot_read_message_draft_attachment(
                &client,
                account.as_ptr(),
                (*staged).revision,
                c"clip".as_ptr(),
                5,
                6,
                &mut found,
                &mut bytes,
                &mut bytes_len,
            ),
            MarmotStatus::Ok
        );
        assert_eq!(
            (found, std::slice::from_raw_parts(bytes, bytes_len)),
            (1, &b"backed"[..])
        );
        crate::marmot_bytes_free(bytes, bytes_len);
        let unnamed = || crate::types::draft::MarmotMessageDraftAttachmentInput {
            id: ptr::null(),
            ..attachment
        };
        let keep = [
            crate::types::draft::MarmotMessageDraftAttachmentSaveInput {
                retained_id: c"clip".as_ptr(),
                attachment: unnamed(),
                removed_id: ptr::null(),
            },
            crate::types::draft::MarmotMessageDraftAttachmentSaveInput {
                retained_id: ptr::null(),
                attachment: unnamed(),
                removed_id: c"empty".as_ptr(),
            },
        ];
        let mut kept = ptr::null_mut();
        assert_eq!(
            marmot_save_message_draft_inputs_if_revision(
                &client,
                account.as_ptr(),
                (*staged).revision,
                c"caption".as_ptr(),
                ptr::null(),
                keep.as_ptr(),
                keep.len(),
                &mut kept,
            ),
            MarmotStatus::Ok
        );
        assert_eq!((*(*kept).draft).media_attachments_len, 1);
        let mut handoff = ptr::null_mut();
        assert_eq!(
            marmot_open_message_draft_attachment_handoff(
                &client,
                account.as_ptr(),
                (*kept).revision,
                c"clip".as_ptr(),
                control,
                &mut handoff,
            ),
            MarmotStatus::Ok
        );
        let path = std::ffi::CStr::from_ptr((*handoff).path).to_str().unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"file-backed body");
        assert_eq!(
            crate::attachment_access::marmot_release_attachment_handoff(&client, (*handoff).lease),
            MarmotStatus::Ok
        );
        crate::attachment_access::marmot_attachment_handoff_free(handoff);
        let mut uploaded = ptr::null_mut();
        assert_eq!(
            marmot_upload_message_draft_attachments(
                &client,
                account.as_ptr(),
                (*kept).revision,
                ptr::null(),
                1,
                ptr::null(),
                control,
                &mut uploaded,
            ),
            MarmotStatus::NullPointer
        );
        crate::file_media::marmot_media_file_transfer_control_free(control);
        marmot_selected_message_draft_free(staged);
        marmot_selected_message_draft_free(edited);
        let edited = kept;
        let mut selected = ptr::null_mut();
        assert_eq!(
            marmot_clear_message_draft_if_revision(
                &client,
                account.as_ptr(),
                (*edited).revision,
                &mut selected
            ),
            MarmotStatus::Ok
        );
        marmot_selected_message_draft_free(selected);
        marmot_selected_message_draft_free(edited);
        marmot_conversation_window_snapshot_free(initial);
        assert_eq!(
            marmot_conversation_window_subscription_cancel(window),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_conversation_window_subscription_next(window, 100, &mut update),
            MarmotStatus::Closed
        );
        marmot_conversation_window_subscription_free(window);
        marmot_conversation_window_subscription_free(ptr::null_mut());
        marmot_conversation_window_snapshot_free(ptr::null_mut());
        marmot_selected_message_draft_free(ptr::null_mut());
    }
    client.block_on(client.marmot.shutdown_and_close()).unwrap();
    drop(relay);
    drop(client);
    let _ = crate::status::take_last_error();
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}
