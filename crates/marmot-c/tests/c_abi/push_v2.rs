//! C ABI round-trip, out-pointer preflight, fail-closed KEM validation,
//! and leak-free deep-free checks for `marmot-push-v2`.

use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr;
use std::sync::Mutex;

use marmot_c::commands::{
    marmot_create_identity, marmot_push_server_kem_config, marmot_set_push_server_kem_public_key,
    marmot_upsert_push_registration_v2,
};
use marmot_c::secret_store::{MarmotSecretStore, MarmotSecretStoreStatus as StoreStatus};
use marmot_c::types::account::marmot_account_summary_free;
use marmot_c::types::push::{
    MarmotPushPlatform, MarmotPushRegistrationSyncResult, MarmotPushServerKemConfig,
    marmot_push_registration_sync_result_free, marmot_push_server_kem_config_free,
};
use marmot_c::{
    MarmotClient, MarmotStatus, marmot_client_free, marmot_client_new_with_options,
    marmot_client_shutdown, marmot_client_start,
};

#[derive(Default)]
struct Vault(Mutex<std::collections::HashMap<(String, String), String>>);

unsafe fn input_text(value: *const c_char) -> Result<String, u32> {
    if value.is_null() {
        return Err(StoreStatus::Failed as u32);
    }
    unsafe { CStr::from_ptr(value) }
        .to_str()
        .map(str::to_owned)
        .map_err(|_| StoreStatus::Failed as u32)
}

unsafe fn has_key(
    data: *mut c_void,
    key: *const c_char,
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

unsafe extern "C" fn has_label(data: *mut c_void, key: *const c_char, out: *mut u8) -> u32 {
    unsafe { has_key(data, key, out, |(label, _), key| label == key) }
}

unsafe extern "C" fn has_account(data: *mut c_void, key: *const c_char, out: *mut u8) -> u32 {
    unsafe { has_key(data, key, out, |(_, account), key| account == key) }
}

unsafe fn with_entry(
    data: *mut c_void,
    label: *const c_char,
    account: *const c_char,
    apply: impl FnOnce(
        &mut std::collections::HashMap<(String, String), String>,
        (String, String),
    ) -> u32,
) -> u32 {
    let (Ok(label), Ok(account)) = (unsafe { input_text(label) }, unsafe { input_text(account) })
    else {
        return StoreStatus::Failed as u32;
    };
    let vault = unsafe { &*(data as *const Vault) };
    let Ok(mut entries) = vault.0.lock() else {
        return StoreStatus::Failed as u32;
    };
    apply(&mut entries, (label, account))
}

unsafe extern "C" fn store_write(
    data: *mut c_void,
    label: *const c_char,
    account: *const c_char,
    secret: *const c_char,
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
    data: *mut c_void,
    label: *const c_char,
    account: *const c_char,
    out: *mut *mut c_char,
) -> u32 {
    unsafe {
        with_entry(data, label, account, |entries, key| {
            let Some(secret) = entries.get(&key) else {
                return StoreStatus::NotFound as u32;
            };
            let Ok(secret) = CString::new(secret.as_str()) else {
                return StoreStatus::Failed as u32;
            };
            out.write(secret.into_raw());
            StoreStatus::Ok as u32
        })
    }
}

unsafe extern "C" fn store_remove(
    data: *mut c_void,
    label: *const c_char,
    account: *const c_char,
) -> u32 {
    unsafe {
        with_entry(data, label, account, |entries, key| {
            entries.remove(&key);
            StoreStatus::Ok as u32
        })
    }
}

unsafe extern "C" fn store_free(_: *mut c_void, value: *mut c_char) {
    if !value.is_null() {
        drop(unsafe { CString::from_raw(value) });
    }
}

unsafe extern "C" fn store_destroy(data: *mut c_void) {
    drop(unsafe { Box::from_raw(data as *mut Vault) });
}

struct PushFixture {
    client: *mut MarmotClient,
    account: CString,
    _home: tempfile::TempDir,
    _relay: nostr_sdk::local_relay::MockRelay,
    _runtime: tokio::runtime::Runtime,
}

impl PushFixture {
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
        let store = MarmotSecretStore {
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
        let mut client = ptr::null_mut();
        let status = unsafe {
            marmot_client_new_with_options(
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
            unsafe { store_destroy(data.cast()) };
            panic!("host-memory constructor failed: {status:?}");
        }
        assert_eq!(unsafe { marmot_client_start(client) }, MarmotStatus::Ok);
        let mut account_ptr = ptr::null_mut();
        assert_eq!(
            unsafe {
                marmot_create_identity(
                    client,
                    relays.as_ptr(),
                    1,
                    relays.as_ptr(),
                    1,
                    ptr::null(),
                    0,
                    0,
                    &mut account_ptr,
                )
            },
            MarmotStatus::Ok
        );
        let account = unsafe { CStr::from_ptr((*account_ptr).account_id_hex) }.to_owned();
        unsafe { marmot_account_summary_free(account_ptr) };
        Self {
            client,
            account,
            _home: home,
            _relay: relay,
            _runtime: runtime,
        }
    }
}

impl Drop for PushFixture {
    fn drop(&mut self) {
        unsafe {
            marmot_client_shutdown(self.client);
            marmot_client_free(self.client);
        }
    }
}

#[test]
fn push_v2_c_abi_round_trip_preflight_and_fail_closed_validation() {
    let fx = PushFixture::new();
    let server_hex = CString::new(nostr::prelude::Keys::generate().public_key().to_hex()).unwrap();
    let token = CString::new("11".repeat(32)).unwrap();
    let relay_hint = CString::new("wss://relay.example").unwrap();
    let valid_kem = vec![0x33_u8; 1_216];

    // 1. Out-pointer preflight rejects NULL out-pointers immediately.
    assert_eq!(
        unsafe {
            marmot_push_server_kem_config(
                fx.client,
                fx.account.as_ptr(),
                server_hex.as_ptr(),
                ptr::null_mut(),
            )
        },
        MarmotStatus::NullPointer
    );
    assert_eq!(
        unsafe {
            marmot_set_push_server_kem_public_key(
                fx.client,
                fx.account.as_ptr(),
                server_hex.as_ptr(),
                valid_kem.as_ptr(),
                valid_kem.len(),
                ptr::null_mut(),
            )
        },
        MarmotStatus::NullPointer
    );
    assert_eq!(
        unsafe {
            marmot_upsert_push_registration_v2(
                fx.client,
                fx.account.as_ptr(),
                MarmotPushPlatform::Apns as u32,
                token.as_ptr(),
                server_hex.as_ptr(),
                ptr::null(),
                0,
                relay_hint.as_ptr(),
                ptr::null_mut(),
            )
        },
        MarmotStatus::NullPointer
    );

    // 2. (NULL, >0) KEM buffer fails with NullPointer, (non-null, 0) fails closed without silent None.
    let mut reg_out: *mut MarmotPushRegistrationSyncResult =
        std::ptr::dangling_mut::<MarmotPushRegistrationSyncResult>();
    assert_eq!(
        unsafe {
            marmot_upsert_push_registration_v2(
                fx.client,
                fx.account.as_ptr(),
                MarmotPushPlatform::Apns as u32,
                token.as_ptr(),
                server_hex.as_ptr(),
                ptr::null(),
                16,
                relay_hint.as_ptr(),
                &mut reg_out,
            )
        },
        MarmotStatus::NullPointer
    );
    assert!(reg_out.is_null(), "stale out pointer must be cleared");

    let empty_non_null = [0_u8; 1];
    reg_out = ptr::dangling_mut();
    assert_eq!(
        unsafe {
            marmot_upsert_push_registration_v2(
                fx.client,
                fx.account.as_ptr(),
                MarmotPushPlatform::Apns as u32,
                token.as_ptr(),
                server_hex.as_ptr(),
                empty_non_null.as_ptr(),
                0,
                relay_hint.as_ptr(),
                &mut reg_out,
            )
        },
        MarmotStatus::Runtime
    );
    assert!(reg_out.is_null());
    let detail = marmot_c::marmot_last_error_message();
    assert!(!detail.is_null());
    unsafe {
        assert_eq!(
            CStr::from_ptr(detail),
            c"marmot runtime error: invalid push notification server"
        );
        marmot_c::marmot_string_free(detail);
    }

    // 3. Unset server KEM returns OK + NULL, then set + read + register + clear round-trips cleanly.
    let mut kem_out: *mut MarmotPushServerKemConfig =
        std::ptr::dangling_mut::<MarmotPushServerKemConfig>();
    assert_eq!(
        unsafe {
            marmot_push_server_kem_config(
                fx.client,
                fx.account.as_ptr(),
                server_hex.as_ptr(),
                &mut kem_out,
            )
        },
        MarmotStatus::Ok
    );
    assert!(kem_out.is_null());

    // Registration with (NULL, 0) omits inline KEM cleanly.
    assert_eq!(
        unsafe {
            marmot_upsert_push_registration_v2(
                fx.client,
                fx.account.as_ptr(),
                MarmotPushPlatform::Fcm as u32,
                token.as_ptr(),
                server_hex.as_ptr(),
                ptr::null(),
                0,
                relay_hint.as_ptr(),
                &mut reg_out,
            )
        },
        MarmotStatus::Ok
    );
    assert!(!reg_out.is_null());
    unsafe { marmot_push_registration_sync_result_free(reg_out) };

    assert_eq!(
        unsafe {
            marmot_set_push_server_kem_public_key(
                fx.client,
                fx.account.as_ptr(),
                server_hex.as_ptr(),
                valid_kem.as_ptr(),
                valid_kem.len(),
                &mut kem_out,
            )
        },
        MarmotStatus::Ok
    );
    assert!(!kem_out.is_null());
    assert_eq!(unsafe { (*kem_out).server_kem_pk_len }, 1_216);
    unsafe { marmot_push_server_kem_config_free(kem_out) };

    let mut read_kem = ptr::null_mut();
    assert_eq!(
        unsafe {
            marmot_push_server_kem_config(
                fx.client,
                fx.account.as_ptr(),
                server_hex.as_ptr(),
                &mut read_kem,
            )
        },
        MarmotStatus::Ok
    );
    assert!(!read_kem.is_null());
    assert_eq!(
        unsafe {
            std::slice::from_raw_parts((*read_kem).server_kem_pk, (*read_kem).server_kem_pk_len)
        },
        valid_kem.as_slice()
    );
    unsafe { marmot_push_server_kem_config_free(read_kem) };

    // Registration with inline valid 1,216-byte KEM succeeds and persists cleanly.
    let mut rotated_kem = vec![0x44_u8; 1_216];
    rotated_kem[0] = 0x88;
    let mut reg2_out = ptr::null_mut();
    assert_eq!(
        unsafe {
            marmot_upsert_push_registration_v2(
                fx.client,
                fx.account.as_ptr(),
                MarmotPushPlatform::Apns as u32,
                token.as_ptr(),
                server_hex.as_ptr(),
                rotated_kem.as_ptr(),
                rotated_kem.len(),
                ptr::null(),
                &mut reg2_out,
            )
        },
        MarmotStatus::Ok
    );
    assert!(!reg2_out.is_null());
    unsafe { marmot_push_registration_sync_result_free(reg2_out) };

    let mut rotated_read = ptr::null_mut();
    assert_eq!(
        unsafe {
            marmot_push_server_kem_config(
                fx.client,
                fx.account.as_ptr(),
                server_hex.as_ptr(),
                &mut rotated_read,
            )
        },
        MarmotStatus::Ok
    );
    assert!(!rotated_read.is_null());
    assert_eq!(
        unsafe {
            std::slice::from_raw_parts(
                (*rotated_read).server_kem_pk,
                (*rotated_read).server_kem_pk_len,
            )
        },
        rotated_kem.as_slice()
    );
    unsafe { marmot_push_server_kem_config_free(rotated_read) };
}
