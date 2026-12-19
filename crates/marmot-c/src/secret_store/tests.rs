use std::ffi::c_void;
use std::sync::Mutex;

use crate::secret_store::*;
use crate::{CEnum, MarmotStatus};
use marmot_uniffi::{MarmotKitError, SecretStore};
use std::ffi::{CStr, CString, c_char};

/// Host-side state a test vtable operates on, reached through
/// `user_data`.
#[derive(Default)]
struct HostState {
    entries: Mutex<Vec<(String, String)>>,
    freed: Mutex<usize>,
    destroyed: Mutex<usize>,
    /// Status every op returns instead of running, when set.
    forced_status: Mutex<Option<u32>>,
}

unsafe fn state<'a>(user_data: *mut c_void) -> &'a HostState {
    unsafe { &*(user_data as *const HostState) }
}

unsafe extern "C" fn has_label(
    user_data: *mut c_void,
    key: *const c_char,
    out_present: *mut u8,
) -> u32 {
    let host = unsafe { state(user_data) };
    if let Some(status) = *host.forced_status.lock().unwrap() {
        return status;
    }
    let key = unsafe { CStr::from_ptr(key) }.to_str().unwrap().to_owned();
    let present = host.entries.lock().unwrap().iter().any(|(k, _)| *k == key);
    unsafe { out_present.write(u8::from(present)) };
    MarmotSecretStoreStatus::Ok as u32
}

unsafe extern "C" fn has_account(
    _user_data: *mut c_void,
    _key: *const c_char,
    out_present: *mut u8,
) -> u32 {
    unsafe { out_present.write(0) };
    MarmotSecretStoreStatus::Ok as u32
}

unsafe extern "C" fn write_secret(
    user_data: *mut c_void,
    label: *const c_char,
    _account: *const c_char,
    secret: *const c_char,
) -> u32 {
    let host = unsafe { state(user_data) };
    if let Some(status) = *host.forced_status.lock().unwrap() {
        return status;
    }
    let label = unsafe { CStr::from_ptr(label) }
        .to_str()
        .unwrap()
        .to_owned();
    let secret = unsafe { CStr::from_ptr(secret) }
        .to_str()
        .unwrap()
        .to_owned();
    host.entries.lock().unwrap().push((label, secret));
    MarmotSecretStoreStatus::Ok as u32
}

unsafe extern "C" fn load_secret(
    user_data: *mut c_void,
    label: *const c_char,
    _account: *const c_char,
    out_secret: *mut *mut c_char,
) -> u32 {
    let host = unsafe { state(user_data) };
    if let Some(status) = *host.forced_status.lock().unwrap() {
        return status;
    }
    let label = unsafe { CStr::from_ptr(label) }
        .to_str()
        .unwrap()
        .to_owned();
    let found = host
        .entries
        .lock()
        .unwrap()
        .iter()
        .find(|(k, _)| *k == label)
        .map(|(_, secret)| secret.clone());
    let Some(secret) = found else {
        return MarmotSecretStoreStatus::NotFound as u32;
    };
    // The host owns this allocation until free_secret hands it back.
    unsafe { out_secret.write(std::ffi::CString::new(secret).unwrap().into_raw()) };
    MarmotSecretStoreStatus::Ok as u32
}

unsafe extern "C" fn remove_secret(
    user_data: *mut c_void,
    label: *const c_char,
    _account: *const c_char,
) -> u32 {
    let host = unsafe { state(user_data) };
    let label = unsafe { CStr::from_ptr(label) }
        .to_str()
        .unwrap()
        .to_owned();
    host.entries.lock().unwrap().retain(|(k, _)| *k != label);
    MarmotSecretStoreStatus::Ok as u32
}

unsafe extern "C" fn free_secret(user_data: *mut c_void, secret: *mut c_char) {
    let host = unsafe { state(user_data) };
    *host.freed.lock().unwrap() += 1;
    drop(unsafe { std::ffi::CString::from_raw(secret) });
}

unsafe extern "C" fn destroy(user_data: *mut c_void) {
    *unsafe { state(user_data) }.destroyed.lock().unwrap() += 1;
}

fn vtable(host: &HostState) -> MarmotSecretStore {
    MarmotSecretStore {
        user_data: std::ptr::from_ref(host) as *mut c_void,
        has_secret_for_label: Some(has_label),
        has_secret_for_account_id: Some(has_account),
        write_secret: Some(write_secret),
        load_secret: Some(load_secret),
        remove_secret: Some(remove_secret),
        free_secret: Some(free_secret),
        destroy: Some(destroy),
    }
}

fn store(host: &HostState) -> CSecretStore {
    let vtable = vtable(host);
    unsafe { CSecretStore::from_c(&raw const vtable) }.expect("valid vtable")
}

#[test]
fn callback_store_roundtrips_a_secret() {
    let host = HostState::default();
    let mut table = vtable(&host);
    let store = unsafe { CSecretStore::from_c(&table) }.unwrap();
    table.write_secret = None;
    assert!(unsafe { CSecretStore::from_c(&table) }.is_err());

    assert!(!store.has_secret_for_label("a".into()).unwrap());
    store
        .write_secret("a".into(), "ff".into(), "deadbeef".into())
        .unwrap();
    assert!(store.has_secret_for_label("a".into()).unwrap());
    assert_eq!(
        store.load_secret("a".into(), "ff".into()).unwrap(),
        "deadbeef"
    );
    // The host's buffer went straight back through free_secret.
    assert_eq!(*host.freed.lock().unwrap(), 1);

    store.remove_secret("a".into(), "ff".into()).unwrap();
    assert!(!store.has_secret_for_label("a".into()).unwrap());
    assert!(matches!(
        store.load_secret("a".into(), "ff".into()),
        Err(MarmotKitError::SecretNotFound { .. })
    ));
}

#[test]
fn destroy_fires_once_when_the_store_is_released() {
    let host = HostState::default();
    let store = std::sync::Arc::new(store(&host));
    let last = store.clone();
    store.arm();
    drop(store);
    assert_eq!(*host.destroyed.lock().unwrap(), 0);
    drop(last);
    assert_eq!(*host.destroyed.lock().unwrap(), 1);
}

#[test]
fn destroy_is_suppressed_when_construction_never_armed_the_store() {
    // A constructor that fails after accepting the vtable drops the
    // store unarmed; the host still owns user_data.
    let host = HostState::default();
    drop(store(&host));
    assert_eq!(*host.destroyed.lock().unwrap(), 0);
}

#[test]
fn error_statuses_map_to_their_marmot_status() {
    let host = HostState::default();
    let store = store(&host);

    for (raw, expected) in [
        (
            MarmotSecretStoreStatus::NotFound,
            MarmotStatus::SecretNotFound,
        ),
        (
            MarmotSecretStoreStatus::Unavailable,
            MarmotStatus::KeystoreUnavailable,
        ),
        (MarmotSecretStoreStatus::Failed, MarmotStatus::Runtime),
    ] {
        *host.forced_status.lock().unwrap() = Some(raw as u32);
        let err = store
            .has_secret_for_label("a".into())
            .expect_err("forced failure");
        assert_eq!(crate::status::status_from_error(&err), expected);
    }
}

#[test]
fn an_out_of_range_status_is_rejected_as_invalid_argument() {
    // The discriminant validation itself is what the C caller sees as
    // MARMOT_STATUS_INVALID_ARGUMENT.
    assert_eq!(
        MarmotSecretStoreStatus::from_c(4),
        Err(MarmotStatus::InvalidArgument)
    );
    assert_eq!(
        MarmotSecretStoreStatus::from_c(u32::MAX),
        Err(MarmotStatus::InvalidArgument)
    );

    // An out-of-range status from a live callback surfaces as a store
    // failure rather than being read as a valid enum (which would be
    // undefined behavior).
    let host = HostState::default();
    let store = store(&host);
    *host.forced_status.lock().unwrap() = Some(4242);
    let err = store
        .has_secret_for_label("a".into())
        .expect_err("out-of-range status");
    assert!(matches!(&err, MarmotKitError::Runtime { .. }));
    assert_eq!(
        crate::status::status_from_error(&err),
        MarmotStatus::Runtime
    );
    assert!(err.to_string().contains("out of range"), "{err}");
}

#[test]
fn a_panic_around_a_callback_is_caught_and_reported() {
    // A panic must never unwind out of the store adapter into the
    // runtime worker that called it. (A panic inside the `extern "C"`
    // callback itself aborts at its own ABI boundary and is
    // unreachable from here, which is exactly why the host contract
    // forbids unwinding.)
    let err =
        guard("load_secret", || panic!("marshalling blew up")).expect_err("panic must not escape");
    assert!(err.to_string().contains("panicked"), "{err}");
}

#[test]
fn a_missing_required_callback_is_rejected() {
    let host = HostState::default();
    let complete = vtable(&host);
    for (name, table) in [
        (
            "has_secret_for_label",
            MarmotSecretStore {
                has_secret_for_label: None,
                ..complete
            },
        ),
        (
            "has_secret_for_account_id",
            MarmotSecretStore {
                has_secret_for_account_id: None,
                ..complete
            },
        ),
        (
            "write_secret",
            MarmotSecretStore {
                write_secret: None,
                ..complete
            },
        ),
        (
            "load_secret",
            MarmotSecretStore {
                load_secret: None,
                ..complete
            },
        ),
        (
            "remove_secret",
            MarmotSecretStore {
                remove_secret: None,
                ..complete
            },
        ),
        (
            "free_secret",
            MarmotSecretStore {
                free_secret: None,
                ..complete
            },
        ),
    ] {
        assert_eq!(
            unsafe { CSecretStore::from_c(&table) }.err(),
            Some(MarmotStatus::NullPointer)
        );
        assert_eq!(
            crate::status::take_last_error(),
            Some(format!("secret store callback {name} was NULL"))
        );
    }
    assert_eq!(
        unsafe { CSecretStore::from_c(std::ptr::null()) }.err(),
        Some(MarmotStatus::NullPointer)
    );
}

#[test]
fn malformed_secrets_never_reach_storage_or_leak_a_host_buffer() {
    unsafe extern "C" fn invalid_utf8(
        _: *mut c_void,
        _: *const c_char,
        _: *const c_char,
        out: *mut *mut c_char,
    ) -> u32 {
        let buf = CString::new([0xff]).unwrap();
        unsafe { out.write(buf.into_raw()) };
        MarmotSecretStoreStatus::Ok as u32
    }
    let host = HostState::default();
    let store = store(&host);
    assert!(matches!(
        store.write_secret("label".into(), "id".into(), "a\0b".into()),
        Err(MarmotKitError::Runtime { .. })
    ));
    assert!(host.entries.lock().unwrap().is_empty());

    *host.forced_status.lock().unwrap() = Some(MarmotSecretStoreStatus::Ok as u32);
    let error = store.load_secret("label".into(), "id".into()).unwrap_err();
    assert!(error.to_string().contains("NULL secret"));
    assert_eq!(*host.freed.lock().unwrap(), 0);

    let mut table = vtable(&host);
    table.load_secret = Some(invalid_utf8);
    let store = unsafe { CSecretStore::from_c(&table) }.unwrap();
    let error = store.load_secret("label".into(), "id".into()).unwrap_err();
    assert!(error.to_string().contains("non-UTF-8"));
    assert_eq!(*host.freed.lock().unwrap(), 1);
}
