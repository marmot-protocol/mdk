//! A NULL out-pointer must be rejected *before* the wrapper does any work.
//!
//! Rejecting it afterwards makes a mutating command report failure after
//! its side effect landed (so a retry duplicates it) and makes a
//! subscription read consume an item it can no longer hand back.

use std::ffi::CString;
use std::time::Instant;

use marmot_c::commands::marmot_notification_subscription_event_free;
use marmot_c::commands::{
    marmot_account_selected_relays_only, marmot_begin_onboarding,
    marmot_begin_onboarding_with_options, marmot_catch_up_accounts,
    marmot_catch_up_accounts_with_id, marmot_catch_up_group, marmot_group_app_component,
    marmot_pending_welcome_deliveries, marmot_send_prepared_media_reply_with_client_token,
    marmot_send_prepared_media_with_client_token, marmot_set_group_archived,
    marmot_update_app_component,
};
use marmot_c::subscriptions::{
    MarmotEventsSubscription, MarmotNotificationsSubscription, marmot_events_subscription_free,
    marmot_events_subscription_next, marmot_notifications_subscription_free,
    marmot_notifications_subscription_next_event, marmot_subscribe_events,
    marmot_subscribe_notification_events,
};
use marmot_c::types::notification::MarmotNotificationSubscriptionEvent;
use marmot_c::types::onboarding::{
    MARMOT_ONBOARDING_CREATE_MISSING_INBOX_LIST,
    MARMOT_ONBOARDING_PASS_DEVICE_NOTICE_WHEN_NONE_FOUND, MARMOT_ONBOARDING_SELECTED_RELAYS_ONLY,
    marmot_onboarding_snapshot_free,
};
use marmot_c::{MarmotClient, MarmotStatus, marmot_client_free, marmot_client_shutdown};

use marmot_c::secret_store::MarmotSecretStoreStatus as StoreStatus;

// All ownership here is a private host fixture in the existing binary.
// No platform keystore and no assertion-skipping constructor path.
#[derive(Default)]
struct Vault(std::sync::Mutex<std::collections::HashMap<(String, String), String>>);
unsafe fn input_text(value: *const std::ffi::c_char) -> Result<String, u32> {
    if value.is_null() {
        return Err(StoreStatus::Failed as u32);
    }
    unsafe { std::ffi::CStr::from_ptr(value) }
        .to_str()
        .map(str::to_owned)
        .map_err(|_| StoreStatus::Failed as u32)
}
unsafe fn has_entry(
    data: *mut std::ffi::c_void,
    key: *const std::ffi::c_char,
    out: *mut u8,
    matches: impl Fn(&(String, String), &str) -> bool,
) -> u32 {
    let Ok(key) = (unsafe { input_text(key) }) else {
        return StoreStatus::Failed as u32;
    };
    let vault = unsafe { &*(data as *const Vault) };
    let Ok(entries) = vault.0.lock() else {
        return StoreStatus::Failed as u32;
    };
    unsafe { out.write(u8::from(entries.keys().any(|entry| matches(entry, &key)))) };
    StoreStatus::Ok as u32
}
unsafe extern "C" fn has_label(
    data: *mut std::ffi::c_void,
    key: *const std::ffi::c_char,
    out: *mut u8,
) -> u32 {
    unsafe { has_entry(data, key, out, |(label, _), key| label == key) }
}
unsafe extern "C" fn has_account(
    data: *mut std::ffi::c_void,
    key: *const std::ffi::c_char,
    out: *mut u8,
) -> u32 {
    unsafe { has_entry(data, key, out, |(_, account), key| account == key) }
}
unsafe extern "C" fn store_write(
    data: *mut std::ffi::c_void,
    label: *const std::ffi::c_char,
    account: *const std::ffi::c_char,
    secret: *const std::ffi::c_char,
) -> u32 {
    let (Ok(label), Ok(account), Ok(secret)) = (
        unsafe { input_text(label) },
        unsafe { input_text(account) },
        unsafe { input_text(secret) },
    ) else {
        return StoreStatus::Failed as u32;
    };
    let vault = unsafe { &*(data as *const Vault) };
    let Ok(mut entries) = vault.0.lock() else {
        return StoreStatus::Failed as u32;
    };
    entries.insert((label, account), secret);
    StoreStatus::Ok as u32
}
unsafe extern "C" fn store_load(
    data: *mut std::ffi::c_void,
    label: *const std::ffi::c_char,
    account: *const std::ffi::c_char,
    out: *mut *mut std::ffi::c_char,
) -> u32 {
    let (Ok(label), Ok(account)) = (unsafe { input_text(label) }, unsafe { input_text(account) })
    else {
        return StoreStatus::Failed as u32;
    };
    let vault = unsafe { &*(data as *const Vault) };
    let Ok(entries) = vault.0.lock() else {
        return StoreStatus::Failed as u32;
    };
    let Some(secret) = entries.get(&(label, account)) else {
        return StoreStatus::NotFound as u32;
    };
    let Ok(secret) = CString::new(secret.as_str()) else {
        return StoreStatus::Failed as u32;
    };
    unsafe { out.write(secret.into_raw()) };
    StoreStatus::Ok as u32
}
unsafe extern "C" fn store_remove(
    data: *mut std::ffi::c_void,
    label: *const std::ffi::c_char,
    account: *const std::ffi::c_char,
) -> u32 {
    let (Ok(label), Ok(account)) = (unsafe { input_text(label) }, unsafe { input_text(account) })
    else {
        return StoreStatus::Failed as u32;
    };
    let vault = unsafe { &*(data as *const Vault) };
    let Ok(mut entries) = vault.0.lock() else {
        return StoreStatus::Failed as u32;
    };
    entries.remove(&(label, account));
    StoreStatus::Ok as u32
}
unsafe extern "C" fn store_free(_: *mut std::ffi::c_void, value: *mut std::ffi::c_char) {
    if !value.is_null() {
        drop(unsafe { CString::from_raw(value) });
    }
}
unsafe extern "C" fn store_destroy(data: *mut std::ffi::c_void) {
    drop(unsafe { Box::from_raw(data as *mut Vault) });
}

struct ClientFixture {
    client: *mut MarmotClient,
    account: CString,
    a: CString,
    b: CString,
    relay_url: CString,
    _home: tempfile::TempDir,
    _relay: nostr_sdk::local_relay::MockRelay,
    _relay_runtime: tokio::runtime::Runtime,
}
impl ClientFixture {
    fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let relay = runtime
            .block_on(nostr_sdk::local_relay::MockRelay::run())
            .unwrap();
        let relay_url = CString::new(runtime.block_on(relay.url()).to_string()).unwrap();
        let home = tempfile::tempdir().unwrap();
        let path = CString::new(home.path().to_str().unwrap()).unwrap();
        let data = Box::into_raw(Box::new(Vault::default()));
        let store = marmot_c::secret_store::MarmotSecretStore {
            user_data: data.cast(),
            has_secret_for_label: Some(has_label),
            has_secret_for_account_id: Some(has_account),
            write_secret: Some(store_write),
            load_secret: Some(store_load),
            remove_secret: Some(store_remove),
            free_secret: Some(store_free),
            destroy: Some(store_destroy),
        };
        let relays = [relay_url.as_ptr()];
        let mut client = std::ptr::null_mut();
        let status = unsafe {
            marmot_c::marmot_client_new_with_options(
                path.as_ptr(),
                relays.as_ptr(),
                1,
                marmot_c::MarmotRelayPolicy::AllowLoopback as u32,
                &store,
                marmot_c::deployment::OwnedDeployment::white_noise().as_ptr(),
                &mut client,
            )
        };
        if status != MarmotStatus::Ok {
            // Failed constructors explicitly leave this context with the host.
            unsafe { store_destroy(data.cast()) };
            panic!("host-memory constructor: {status:?}");
        }
        let fixture = Self {
            client,
            account: CString::default(),
            a: CString::default(),
            b: CString::default(),
            relay_url,
            _home: home,
            _relay: relay,
            _relay_runtime: runtime,
        };
        assert_eq!(
            unsafe { marmot_c::marmot_client_start(client) },
            MarmotStatus::Ok
        );
        fixture
    }
    fn populate(&mut self) {
        let relays = [self.relay_url.as_ptr()];
        let mut account = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                marmot_c::commands::marmot_create_identity(
                    self.client,
                    relays.as_ptr(),
                    1,
                    relays.as_ptr(),
                    1,
                    std::ptr::null(),
                    0,
                    0,
                    &mut account,
                )
            },
            MarmotStatus::Ok
        );
        self.account = unsafe { std::ffi::CStr::from_ptr((*account).account_id_hex) }.to_owned();
        unsafe { marmot_c::types::account::marmot_account_summary_free(account) };
        self.a = self.create_group(c"preflight A");
        self.b = self.create_group(c"preflight B");
        assert_ne!(self.a, self.b);
    }
    fn create_group(&self, name: &std::ffi::CStr) -> CString {
        let mut group = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                marmot_c::commands::marmot_create_group(
                    self.client,
                    self.account.as_ptr(),
                    name.as_ptr(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    &mut group,
                )
            },
            MarmotStatus::Ok
        );
        let owned = unsafe { std::ffi::CStr::from_ptr((*group).group_id_hex) }.to_owned();
        unsafe { marmot_c::types::group::marmot_group_creation_free(group) };
        owned
    }
    fn archive(&self, group: &std::ffi::CStr, archived: bool) {
        let mut result = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                marmot_set_group_archived(
                    self.client,
                    self.account.as_ptr(),
                    group.as_ptr(),
                    u8::from(archived),
                    &mut result,
                )
            },
            MarmotStatus::Ok
        );
        assert!(!result.is_null());
        assert_eq!(unsafe { (*result).archived }, archived);
        unsafe { marmot_c::types::group::marmot_app_group_record_free(result) };
    }
    fn archived(&self, group: &std::ffi::CStr) -> bool {
        let mut result = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                marmot_c::commands::marmot_chat_list_row(
                    self.client,
                    self.account.as_ptr(),
                    group.as_ptr(),
                    &mut result,
                )
            },
            MarmotStatus::Ok
        );
        assert!(!result.is_null());
        assert_eq!(
            unsafe { std::ffi::CStr::from_ptr((*result).group_id_hex) },
            group
        );
        let archived = unsafe { (*result).archived };
        unsafe { marmot_c::types::chat_list::marmot_chat_list_row_free(result) };
        archived
    }
}
impl Drop for ClientFixture {
    fn drop(&mut self) {
        unsafe {
            marmot_client_shutdown(self.client);
            marmot_client_free(self.client);
        }
    }
}

// Only queue position is compared for unrelated events. The explicit archive
// markers additionally pin known account/group/trigger/state independently of
// the reference stream. No raw struct padding or freed record is inspected.
#[derive(Debug, PartialEq, Eq)]
struct EventKey {
    tag: u32,
    account: Option<String>,
    group: Option<String>,
    archive: Option<bool>,
}
unsafe fn event_key(value: &marmot_c::types::event::MarmotEvent) -> EventKey {
    use marmot_c::types::event::MarmotEvent;
    let tag = unsafe { *(value as *const MarmotEvent as *const u32) };
    let mut key = EventKey {
        tag,
        account: None,
        group: None,
        archive: None,
    };
    match value {
        MarmotEvent::ProjectionUpdated { update }
            if update.update.chat_list_trigger
                == marmot_c::types::chat_list::MarmotChatListUpdateTrigger::ArchiveChanged =>
        {
            key.account = Some(
                unsafe { std::ffi::CStr::from_ptr(update.account_id_hex) }
                    .to_str()
                    .expect("runtime identifiers are UTF-8")
                    .to_owned(),
            );
            key.group = Some(
                unsafe { std::ffi::CStr::from_ptr(update.update.group_id_hex) }
                    .to_str()
                    .expect("runtime identifiers are UTF-8")
                    .to_owned(),
            );
            if !update.update.chat_list_row.is_null() {
                key.archive = Some(unsafe { (*update.update.chat_list_row).archived });
            }
        }
        MarmotEvent::GroupStateUpdated {
            account_id_hex,
            group_id_hex,
            ..
        }
        | MarmotEvent::GroupJoined {
            account_id_hex,
            group_id_hex,
            ..
        }
        | MarmotEvent::GroupEvent {
            account_id_hex,
            group_id_hex,
            ..
        } => {
            key.account = Some(
                unsafe { std::ffi::CStr::from_ptr(*account_id_hex) }
                    .to_str()
                    .expect("runtime identifiers are UTF-8")
                    .to_owned(),
            );
            key.group = Some(
                unsafe { std::ffi::CStr::from_ptr(*group_id_hex) }
                    .to_str()
                    .expect("runtime identifiers are UTF-8")
                    .to_owned(),
            );
        }
        _ => {}
    }
    key
}
impl EventKey {
    fn marker(&self, account: &std::ffi::CStr, group: &std::ffi::CStr, archived: bool) -> bool {
        self.account.as_deref() == Some(account.to_str().unwrap())
            && self.group.as_deref() == Some(group.to_str().unwrap())
            && self.archive == Some(archived)
    }
}
/// A NULL context with `Ok` means "cannot be placed"; a failure is a status.
#[test]
fn thread_reply_context_separates_unavailable_from_failed() {
    let mut fixture = ClientFixture::new();
    fixture.populate();
    let sent_id = |sent: *mut marmot_c::types::account::MarmotSendSummary| {
        let summary = unsafe { sent.as_ref() }.expect("a send returns a summary");
        assert_eq!(summary.message_ids_len, 1);
        let id = unsafe { std::ffi::CStr::from_ptr(*summary.message_ids) }.to_owned();
        unsafe { marmot_c::types::account::marmot_send_summary_free(sent) };
        id
    };
    let mut sent = std::ptr::null_mut();
    assert_eq!(
        unsafe {
            marmot_c::commands::marmot_send_text(
                fixture.client,
                fixture.account.as_ptr(),
                fixture.a.as_ptr(),
                c"root".as_ptr(),
                &mut sent,
            )
        },
        MarmotStatus::Ok
    );
    let root = sent_id(sent);
    // A reply is another kind than its root, so swapped fields would show.
    assert_eq!(
        unsafe {
            marmot_c::commands::marmot_send_thread_message(
                fixture.client,
                fixture.account.as_ptr(),
                fixture.a.as_ptr(),
                root.as_ptr(),
                c"reply".as_ptr(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                &mut sent,
            )
        },
        MarmotStatus::Ok
    );
    let reply = sent_id(sent);

    let context = |group: &std::ffi::CStr, parent: &std::ffi::CStr| {
        let mut out = std::ptr::dangling_mut();
        let status = unsafe {
            marmot_c::commands::marmot_thread_reply_context(
                fixture.client,
                fixture.account.as_ptr(),
                group.as_ptr(),
                parent.as_ptr(),
                &mut out,
            )
        };
        (status, out)
    };
    let (status, found) = context(&fixture.a, &reply);
    assert_eq!(status, MarmotStatus::Ok);
    let record = unsafe { found.as_ref() }.expect("a stored parent has a context");
    for (field, expected) in [
        (record.root_message_id_hex, &root),
        (record.root_author, &fixture.account),
        (record.parent_author, &fixture.account),
    ] {
        assert_eq!(
            unsafe { std::ffi::CStr::from_ptr(field) },
            expected.as_c_str()
        );
    }
    assert_eq!((record.root_kind, record.parent_kind), (9, 1111));
    unsafe { marmot_c::types::timeline::marmot_thread_reply_context_free(found) };

    // The message is in group A, so group B cannot place a reply to it.
    let (status, unavailable) = context(&fixture.b, &root);
    assert_eq!(status, MarmotStatus::Ok);
    assert!(unavailable.is_null());
    unsafe { marmot_c::types::timeline::marmot_thread_reply_context_free(unavailable) };

    let (status, failed) = context(c"not-hex", &root);
    assert_eq!(status, MarmotStatus::InvalidHex);
    assert!(failed.is_null());
}

struct Events(*mut MarmotEventsSubscription);
impl Events {
    fn new(client: *mut MarmotClient) -> Self {
        let mut sub = std::ptr::null_mut();
        assert_eq!(
            unsafe { marmot_subscribe_events(client, &mut sub) },
            MarmotStatus::Ok
        );
        assert!(!sub.is_null());
        Self(sub)
    }
    fn through(
        &self,
        account: &std::ffi::CStr,
        group: &std::ffi::CStr,
        archived: bool,
    ) -> Vec<EventKey> {
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let mut prefix = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "produced archive fence did not arrive");
            let mut event = std::ptr::null_mut();
            let millis = u32::try_from(left.as_millis()).unwrap_or(u32::MAX).max(1);
            assert_eq!(
                unsafe { marmot_events_subscription_next(self.0, millis, &mut event) },
                MarmotStatus::Ok
            );
            assert!(!event.is_null());
            let key = unsafe { event_key(&*event) };
            unsafe { marmot_c::types::event::marmot_event_free(event) };
            let marker = key.marker(account, group, archived);
            prefix.push(key);
            if marker {
                return prefix;
            }
            assert!(
                prefix.len() <= 256,
                "bounded fixture must not lag its event buffer"
            );
        }
    }
}
impl Drop for Events {
    fn drop(&mut self) {
        unsafe { marmot_events_subscription_free(self.0) };
    }
}

#[test]
fn null_out_is_rejected_before_the_command_runs() {
    let mut fixture = ClientFixture::new();
    let client = fixture.client;
    let account = CString::new("npub1nobody").unwrap();
    let group = CString::new("00ff").unwrap();
    // Retain original guard precedence before establishing valid mutation.
    let status = unsafe {
        marmot_set_group_archived(
            client,
            account.as_ptr(),
            group.as_ptr(),
            1,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, MarmotStatus::NullPointer);

    // Neither the generated optional-record command nor the hand-written
    // component wrapper may read an input string before rejecting the output.
    let invalid_utf8 = [0xffu8, 0];
    let status = unsafe {
        marmot_group_app_component(
            client,
            invalid_utf8.as_ptr().cast(),
            group.as_ptr(),
            0xf301,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, MarmotStatus::NullPointer);
    let status = unsafe {
        marmot_update_app_component(
            client,
            invalid_utf8.as_ptr().cast(),
            group.as_ptr(),
            0xf301,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, MarmotStatus::NullPointer);

    fixture.populate();
    assert!(!fixture.archived(&fixture.a));
    let status = unsafe {
        marmot_set_group_archived(
            client,
            fixture.account.as_ptr(),
            fixture.a.as_ptr(),
            1,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, MarmotStatus::NullPointer);
    assert!(
        !fixture.archived(&fixture.a),
        "invalid output cannot archive a valid group"
    );
    fixture.archive(&fixture.a, true);
    assert!(
        fixture.archived(&fixture.a),
        "positive control reaches the same valid mutation"
    );
}

#[test]
fn group_output_preflight() {
    unsafe {
        let mut pending = std::ptr::dangling_mut();
        assert_eq!(
            marmot_pending_welcome_deliveries(std::ptr::null(), std::ptr::null(), &raw mut pending),
            MarmotStatus::NullPointer
        );
        assert!(
            pending.is_null(),
            "output must be cleared before reading the client or account"
        );
        let mut out = std::ptr::dangling_mut();
        assert_eq!(
            marmot_update_app_component(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                0xf301,
                std::ptr::null(),
                0,
                &raw mut out
            ),
            MarmotStatus::NullPointer
        );
        assert!(out.is_null());
    }
}

#[test]
fn null_out_is_rejected_before_a_subscription_read_dequeues() {
    let mut fixture = ClientFixture::new();
    let subject = Events::new(fixture.client);
    // Keep the original prompt-refusal assertion on a real empty stream.
    let started = Instant::now();
    let status = unsafe { marmot_events_subscription_next(subject.0, 5_000, std::ptr::null_mut()) };
    assert_eq!(status, MarmotStatus::NullPointer);
    assert!(
        started.elapsed().as_millis() < 1_000,
        "next() waited on the stream before validating its out-pointer"
    );

    fixture.populate();
    let reference = Events::new(fixture.client);
    fixture.archive(&fixture.a, true);
    let subject_alignment = subject.through(&fixture.account, &fixture.a, true);
    let reference_alignment = reference.through(&fixture.account, &fixture.a, true);
    assert!(
        subject_alignment
            .last()
            .unwrap()
            .marker(&fixture.account, &fixture.a, true)
    );
    assert!(
        reference_alignment
            .last()
            .unwrap()
            .marker(&fixture.account, &fixture.a, true)
    );

    // Both receivers now name the same broadcast position. Real unrelated
    // events remain in their observed prefixes instead of being guessed away.
    fixture.archive(&fixture.a, false);
    assert!(!fixture.archived(&fixture.a));
    let queued = reference.through(&fixture.account, &fixture.a, false);
    assert!(
        queued
            .last()
            .unwrap()
            .marker(&fixture.account, &fixture.a, false)
    );
    let status = unsafe { marmot_events_subscription_next(subject.0, 5_000, std::ptr::null_mut()) };
    assert_eq!(status, MarmotStatus::NullPointer);

    // A distinct produced fence turns a dropped head into an observed prefix
    // mismatch, rather than relying only on waiting for a missing item.
    fixture.archive(&fixture.b, true);
    assert!(fixture.archived(&fixture.b));
    let mut expected = queued;
    expected.extend(reference.through(&fixture.account, &fixture.b, true));
    let actual = subject.through(&fixture.account, &fixture.b, true);
    assert!(
        actual
            .iter()
            .any(|key| key.marker(&fixture.account, &fixture.a, false))
    );
    assert!(
        actual
            .last()
            .unwrap()
            .marker(&fixture.account, &fixture.b, true)
    );
    assert_eq!(
        actual, expected,
        "NULL output preserves the entire queued prefix and order"
    );
}

#[test]
fn prepared_media_snapshot_output_is_preflighted_before_any_input_is_used() {
    #[track_caller]
    fn assert_preflight<T>(send: impl Fn(*mut *mut T) -> MarmotStatus) {
        let mut stale = std::ptr::dangling_mut::<T>();
        for (out, expected) in [
            (std::ptr::null_mut(), c"out-pointer argument was NULL"),
            (&raw mut stale, c"client handle was NULL"),
        ] {
            assert_eq!(send(out), MarmotStatus::NullPointer);
            let detail = marmot_c::marmot_last_error_message();
            assert!(!detail.is_null());
            unsafe {
                assert_eq!(std::ffi::CStr::from_ptr(detail), expected);
                marmot_c::marmot_string_free(detail);
            }
        }
        assert!(stale.is_null());
    }

    assert_preflight(|out| unsafe {
        marmot_send_prepared_media_with_client_token(
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            out,
        )
    });
    assert_preflight(|out| unsafe {
        marmot_send_prepared_media_reply_with_client_token(
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            out,
        )
    });
}

#[test]
fn begin_onboarding_with_options_validates_flags_and_persists_opt_in_options() {
    use nostr::prelude::ToBech32;

    let fixture = ClientFixture::new();
    let relays = [fixture.relay_url.as_ptr()];

    // Unknown flag bits are rejected before touching inputs and clear out-pointer.
    for bad_flags in [
        8u32,
        MARMOT_ONBOARDING_CREATE_MISSING_INBOX_LIST | 8,
        u32::MAX,
    ] {
        let mut out = std::ptr::dangling_mut();
        let status = unsafe {
            marmot_begin_onboarding_with_options(
                fixture.client,
                std::ptr::null(),
                relays.as_ptr(),
                1,
                relays.as_ptr(),
                1,
                std::ptr::null(),
                0,
                bad_flags,
                &raw mut out,
            )
        };
        assert_eq!(status, MarmotStatus::InvalidArgument);
        assert!(out.is_null());
    }

    let read_checkpoint_options = |account_id: &str| -> (bool, bool, bool) {
        let account_ref = CString::new(account_id).unwrap();
        let mut selected_relays_only = false;
        assert_eq!(
            unsafe {
                marmot_account_selected_relays_only(
                    fixture.client,
                    account_ref.as_ptr(),
                    &raw mut selected_relays_only,
                )
            },
            MarmotStatus::Ok
        );
        let path = fixture
            ._home
            .path()
            .join("accounts")
            .join(account_id)
            .join("onboarding.json");
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("checkpoint")).expect("json");
        (
            value["options"]["create_missing_inbox_list"]
                .as_bool()
                .expect("create_missing_inbox_list bool"),
            value["options"]["pass_device_notice_when_none_found"]
                .as_bool()
                .expect("pass_device_notice_when_none_found bool"),
            selected_relays_only,
        )
    };

    // marmot_begin_onboarding delegates with flags = 0 (both opt-in flags false).
    let default_keys = nostr::prelude::Keys::generate();
    let default_id = default_keys.public_key().to_hex();
    let default_nsec = CString::new(default_keys.secret_key().to_bech32().unwrap()).unwrap();
    let mut snapshot = std::ptr::null_mut();
    let status = unsafe {
        marmot_begin_onboarding(
            fixture.client,
            default_nsec.as_ptr(),
            relays.as_ptr(),
            1,
            relays.as_ptr(),
            1,
            std::ptr::null(),
            0,
            &raw mut snapshot,
        )
    };
    assert_eq!(status, MarmotStatus::Ok);
    assert!(!snapshot.is_null());
    assert!(unsafe { (*snapshot).created_inbox_list.is_null() });
    unsafe { marmot_onboarding_snapshot_free(snapshot) };
    assert_eq!(read_checkpoint_options(&default_id), (false, false, false));

    // marmot_begin_onboarding_with_options forwards each bitmask combination accurately.
    for (flags, expected) in [
        (
            MARMOT_ONBOARDING_CREATE_MISSING_INBOX_LIST,
            (true, false, false),
        ),
        (MARMOT_ONBOARDING_SELECTED_RELAYS_ONLY, (false, false, true)),
        (
            MARMOT_ONBOARDING_PASS_DEVICE_NOTICE_WHEN_NONE_FOUND,
            (false, true, false),
        ),
        (
            MARMOT_ONBOARDING_CREATE_MISSING_INBOX_LIST
                | MARMOT_ONBOARDING_PASS_DEVICE_NOTICE_WHEN_NONE_FOUND,
            (true, true, false),
        ),
    ] {
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        let nsec = CString::new(keys.secret_key().to_bech32().unwrap()).unwrap();
        let mut out = std::ptr::null_mut();
        let status = unsafe {
            marmot_begin_onboarding_with_options(
                fixture.client,
                nsec.as_ptr(),
                relays.as_ptr(),
                1,
                relays.as_ptr(),
                1,
                std::ptr::null(),
                0,
                flags,
                &raw mut out,
            )
        };
        assert_eq!(status, MarmotStatus::Ok);
        assert!(!out.is_null());
        assert!(unsafe { (*out).created_inbox_list.is_null() });
        unsafe { marmot_onboarding_snapshot_free(out) };
        assert_eq!(read_checkpoint_options(&id), expected);
    }
}

#[test]
fn flat_moderation_clear_ignores_the_relay_array() {
    use marmot_c::commands::{
        marmot_configure_moderation_reporting, marmot_moderation_reporting_available,
    };
    let fixture = ClientFixture::new();
    let recipient = CString::new(nostr::prelude::Keys::generate().public_key().to_hex()).unwrap();
    let relay = fixture.relay_url.as_ptr();
    let invalid = c"\xff".as_ptr();
    let mut available = false;
    unsafe {
        assert_eq!(
            marmot_configure_moderation_reporting(fixture.client, recipient.as_ptr(), &relay, 1),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_moderation_reporting_available(fixture.client, &mut available),
            MarmotStatus::Ok
        );
        assert!(available);
        assert_eq!(
            marmot_configure_moderation_reporting(fixture.client, std::ptr::null(), &invalid, 1),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_moderation_reporting_available(fixture.client, &mut available),
            MarmotStatus::Ok
        );
        assert!(!available);
    }
}

#[test]
fn flat_sticker_submission_checks_token_before_tag_strings() {
    let fixture = ClientFixture::new();
    let invalid = c"\xff".as_ptr();
    let tags = marmot_c::types::common::MarmotStringArray {
        values: &invalid,
        values_len: 1,
    };
    for (token, status) in [
        (std::ptr::null(), MarmotStatus::NullPointer),
        (c"token".as_ptr(), MarmotStatus::InvalidUtf8),
    ] {
        let mut out = std::ptr::dangling_mut();
        assert_eq!(
            unsafe {
                marmot_c::commands::marmot_submit_tagged_sticker(
                    fixture.client,
                    c"account".as_ptr(),
                    c"group".as_ptr(),
                    c"pack".as_ptr(),
                    c"shortcode".as_ptr(),
                    c"digest".as_ptr(),
                    &tags,
                    1,
                    token,
                    &mut out,
                )
            },
            status
        );
        assert!(out.is_null());
    }
}

#[test]
fn send_custom_event_to_members_c_abi_enforces_preflight_audience_and_idempotency() {
    use marmot_c::commands::{
        marmot_local_send_status, marmot_send_custom_event_to_members_with_client_token,
    };
    use marmot_c::types::common::MarmotStringArray;
    use marmot_c::types::local_submissions::{
        marmot_local_send_acceptance_free, marmot_local_send_status_free,
    };

    let mut fixture = ClientFixture::new();
    fixture.populate();

    let content = CString::new(r#"{"answer":"ok"}"#).unwrap();
    let token_bad = CString::new("c-tok-bad").unwrap();

    let assert_rejected = |group: &std::ffi::CStr, members, count, expected| {
        let mut out = std::ptr::dangling_mut();
        assert_eq!(
            unsafe {
                marmot_send_custom_event_to_members_with_client_token(
                    fixture.client,
                    fixture.account.as_ptr(),
                    group.as_ptr(),
                    1202,
                    std::ptr::null(),
                    0,
                    content.as_ptr(),
                    members,
                    count,
                    token_bad.as_ptr(),
                    &raw mut out,
                )
            },
            expected
        );
        assert!(out.is_null());
    };

    // Non-NULL out-pointer is cleared on NULL members with nonzero length.
    assert_rejected(&fixture.a, std::ptr::null(), 1, MarmotStatus::NullPointer);

    // Invalid group hex fails with InvalidHex and clears out-pointer.
    let bad_group = CString::new("not-hex").unwrap();
    let account_only = [fixture.account.as_ptr()];
    assert_rejected(
        &bad_group,
        account_only.as_ptr(),
        account_only.len(),
        MarmotStatus::InvalidHex,
    );

    // Empty member list and malformed member hex fail before admission.
    assert_rejected(&fixture.a, std::ptr::null(), 0, MarmotStatus::Runtime);

    let bad_member = CString::new("not-32-byte-hex").unwrap();
    let bad_members = [bad_member.as_ptr()];
    assert_rejected(
        &fixture.a,
        bad_members.as_ptr(),
        bad_members.len(),
        MarmotStatus::Runtime,
    );

    let account_upper = CString::new(fixture.account.to_str().unwrap().to_uppercase()).unwrap();
    let other_lower = CString::new("bb".repeat(32)).unwrap();
    let other_upper = CString::new("BB".repeat(32)).unwrap();
    let extra = CString::new("cc".repeat(32)).unwrap();
    let token_allowed = CString::new("c-tok-allowed").unwrap();

    let tag_p = CString::new("p").unwrap();
    let tag_e = CString::new("e").unwrap();
    let tag_e_val = CString::new("dd".repeat(32)).unwrap();
    let tag_details = CString::new("details").unwrap();
    let tag_details_val = CString::new(r#"{"action":"interrupt"}"#).unwrap();
    let row_p = [tag_p.as_ptr(), other_lower.as_ptr()];
    let row_e = [tag_e.as_ptr(), tag_e_val.as_ptr()];
    let row_details = [tag_details.as_ptr(), tag_details_val.as_ptr()];
    let tags = [
        MarmotStringArray {
            values: row_p.as_ptr(),
            values_len: row_p.len(),
        },
        MarmotStringArray {
            values: row_e.as_ptr(),
            values_len: row_e.len(),
        },
        MarmotStringArray {
            values: row_details.as_ptr(),
            values_len: row_details.len(),
        },
    ];

    let submit = |content: &std::ffi::CStr,
                  members: &[*const std::ffi::c_char],
                  token: &std::ffi::CStr,
                  out| unsafe {
        marmot_send_custom_event_to_members_with_client_token(
            fixture.client,
            fixture.account.as_ptr(),
            fixture.a.as_ptr(),
            1202,
            tags.as_ptr(),
            tags.len(),
            content.as_ptr(),
            members.as_ptr(),
            members.len(),
            token.as_ptr(),
            out,
        )
    };
    let read_status = |token: &std::ffi::CStr, out| {
        assert_eq!(
            unsafe {
                marmot_local_send_status(
                    fixture.client,
                    fixture.account.as_ptr(),
                    fixture.a.as_ptr(),
                    token.as_ptr(),
                    out,
                )
            },
            MarmotStatus::Ok
        );
    };

    // NULL out-pointer on an otherwise valid submission must be rejected
    // before admission, leaving the client token unassociated.
    let members_initial = [fixture.account.as_ptr(), other_lower.as_ptr()];
    assert_eq!(
        submit(
            &content,
            &members_initial,
            &token_allowed,
            std::ptr::null_mut()
        ),
        MarmotStatus::NullPointer
    );
    let mut preflight_status = std::ptr::dangling_mut();
    read_status(&token_allowed, &raw mut preflight_status);
    assert!(
        preflight_status.is_null(),
        "NULL out-pointer must not admit the submission or bind its token"
    );

    // Positive control: the same valid submission with a writable out-pointer
    // is durably admitted and its acceptance frees cleanly.
    let mut acceptance = std::ptr::null_mut();
    assert_eq!(
        submit(
            &content,
            &members_initial,
            &token_allowed,
            &raw mut acceptance
        ),
        MarmotStatus::Ok
    );
    assert!(!acceptance.is_null());
    let first_message_id = unsafe {
        assert_eq!(
            std::ffi::CStr::from_ptr((*acceptance).client_token),
            token_allowed.as_c_str()
        );
        let id = std::ffi::CStr::from_ptr((*acceptance).message_id_hex).to_owned();
        marmot_local_send_acceptance_free(acceptance);
        id
    };
    assert!(!first_message_id.is_empty());

    // Replaying the same token with reordered, mixed-case, duplicated members
    // returns the identical message id; changing the member set is rejected.
    let members_reordered = [
        other_upper.as_ptr(),
        account_upper.as_ptr(),
        fixture.account.as_ptr(),
    ];
    let mut replayed = std::ptr::null_mut();
    assert_eq!(
        submit(
            &content,
            &members_reordered,
            &token_allowed,
            &raw mut replayed
        ),
        MarmotStatus::Ok
    );
    assert!(!replayed.is_null());
    let replayed_message_id = unsafe {
        let id = std::ffi::CStr::from_ptr((*replayed).message_id_hex).to_owned();
        marmot_local_send_acceptance_free(replayed);
        id
    };
    assert_eq!(replayed_message_id, first_message_id);

    let members_mismatch = [fixture.account.as_ptr(), extra.as_ptr()];
    let mut mismatched = std::ptr::dangling_mut();
    assert_eq!(
        submit(
            &content,
            &members_mismatch,
            &token_allowed,
            &raw mut mismatched
        ),
        MarmotStatus::Runtime
    );
    assert!(mismatched.is_null());

    let wait_settled_state = |token: &std::ffi::CStr| -> (u32, u32) {
        super::secret_store_client::poll_until(
            std::time::Duration::from_secs(10),
            std::time::Duration::from_millis(10),
            "local send status did not settle within 10s",
            || {
                let mut status_ptr = std::ptr::null_mut();
                read_status(token, &raw mut status_ptr);
                if status_ptr.is_null() {
                    return None;
                }
                let (state, published) = unsafe {
                    let s = &*status_ptr;
                    let published = if s.summary.is_null() {
                        0
                    } else {
                        (*s.summary).published
                    };
                    let state = s.state;
                    marmot_local_send_status_free(status_ptr);
                    (state, published)
                };
                (state != 0 && state != 1).then_some((state, published))
            },
        )
    };

    let (allowed_state, published) = wait_settled_state(token_allowed.as_c_str());
    assert_eq!(allowed_state, 2);
    assert!(published > 0);

    // Omitting an active group member settles asynchronously to state 4 (RefusedNewMembers).
    let content_refused = CString::new(r#"{"answer":"refused"}"#).unwrap();
    let token_refused = CString::new("c-tok-refused").unwrap();
    let members_unlisted = [extra.as_ptr()];
    let mut refused = std::ptr::null_mut();
    assert_eq!(
        submit(
            &content_refused,
            &members_unlisted,
            &token_refused,
            &raw mut refused
        ),
        MarmotStatus::Ok
    );
    assert!(!refused.is_null());
    unsafe { marmot_local_send_acceptance_free(refused) };

    let (refused_state, refused_published) = wait_settled_state(token_refused.as_c_str());
    assert_eq!(refused_state, 4);
    assert_eq!(refused_published, 0);
}

#[test]
fn catch_up_accounts_and_notification_next_event_preflight_and_emit_drain_marker() {
    let fixture = ClientFixture::new();

    // The existing one-argument export still runs catch-up.
    assert_eq!(
        unsafe { marmot_catch_up_accounts(fixture.client) },
        MarmotStatus::Ok
    );

    let mut sub: *mut MarmotNotificationsSubscription = std::ptr::null_mut();
    assert_eq!(
        unsafe { marmot_subscribe_notification_events(fixture.client, &raw mut sub) },
        MarmotStatus::Ok
    );
    assert!(!sub.is_null());

    let mut id1: u64 = 0;
    assert_eq!(
        unsafe { marmot_catch_up_accounts_with_id(fixture.client, &raw mut id1) },
        MarmotStatus::Ok
    );
    assert!(id1 >= 1);

    // NULL out-pointer on next_event is rejected before consuming anything.
    assert_eq!(
        unsafe { marmot_notifications_subscription_next_event(sub, 5_000, std::ptr::null_mut()) },
        MarmotStatus::NullPointer
    );

    let mut event: *mut MarmotNotificationSubscriptionEvent = std::ptr::null_mut();
    assert_eq!(
        unsafe { marmot_notifications_subscription_next_event(sub, 5_000, &raw mut event) },
        MarmotStatus::Ok
    );
    assert!(!event.is_null());
    assert!(matches!(
        unsafe { &*event },
        MarmotNotificationSubscriptionEvent::DrainedThrough { catch_up_id } if *catch_up_id == id1
    ));
    unsafe { marmot_notification_subscription_event_free(event) };

    // Reject a NULL result before a catch-up can consume another sequence ID.
    let status = unsafe { marmot_catch_up_accounts_with_id(fixture.client, std::ptr::null_mut()) };
    assert_eq!(status, MarmotStatus::NullPointer);

    let mut id2: u64 = 0;
    assert_eq!(
        unsafe { marmot_catch_up_accounts_with_id(fixture.client, &raw mut id2) },
        MarmotStatus::Ok
    );
    assert_eq!(id2, id1 + 1);

    let mut event2: *mut MarmotNotificationSubscriptionEvent = std::ptr::null_mut();
    assert_eq!(
        unsafe { marmot_notifications_subscription_next_event(sub, 5_000, &raw mut event2) },
        MarmotStatus::Ok
    );
    assert!(!event2.is_null());
    assert!(matches!(
        unsafe { &*event2 },
        MarmotNotificationSubscriptionEvent::DrainedThrough { catch_up_id } if *catch_up_id == id2
    ));
    unsafe { marmot_notification_subscription_event_free(event2) };

    unsafe { marmot_notifications_subscription_free(sub) };
}

#[test]
fn catch_up_group_preflights_null_out_and_returns_not_behind_on_healthy_group() {
    let mut fixture = ClientFixture::new();
    fixture.populate();

    // NULL out-pointer is rejected before dispatching.
    assert_eq!(
        unsafe {
            marmot_catch_up_group(
                fixture.client,
                fixture.account.as_ptr(),
                fixture.a.as_ptr(),
                0,
                0,
                std::ptr::null_mut(),
            )
        },
        MarmotStatus::NullPointer
    );

    // Default budget (`has_max_wait_ms = 0`) on a healthy group returns `NotBehind`.
    let mut default_outcome = marmot_c::types::group::MarmotGroupCatchUpOutcome::TimedOut;
    assert_eq!(
        unsafe {
            marmot_catch_up_group(
                fixture.client,
                fixture.account.as_ptr(),
                fixture.a.as_ptr(),
                0,
                0,
                &raw mut default_outcome,
            )
        },
        MarmotStatus::Ok
    );
    assert_eq!(
        default_outcome,
        marmot_c::types::group::MarmotGroupCatchUpOutcome::NotBehind
    );

    // Explicit budget (`has_max_wait_ms = 1, max_wait_ms = 500`) forwards cleanly and returns `NotBehind`.
    let mut bounded_outcome = marmot_c::types::group::MarmotGroupCatchUpOutcome::TimedOut;
    assert_eq!(
        unsafe {
            marmot_catch_up_group(
                fixture.client,
                fixture.account.as_ptr(),
                fixture.a.as_ptr(),
                1,
                500,
                &raw mut bounded_outcome,
            )
        },
        MarmotStatus::Ok
    );
    assert_eq!(
        bounded_outcome,
        marmot_c::types::group::MarmotGroupCatchUpOutcome::NotBehind
    );
}
