//! SQLite's process-wide setup runs before the first connection. This file
//! holds one test, because it needs a process in which SQLite was never used.

use std::ffi::c_int;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use rusqlite::ffi;
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};

static MUTEXES: OnceLock<ffi::sqlite3_mutex_methods> = OnceLock::new();
/// SQLite reports itself initialized from here on; SQLCipher is not yet.
static SQLITE_INITIALIZED: AtomicBool = AtomicBool::new(false);
static OPEN_FINISHED_DURING_SETUP: AtomicBool = AtomicBool::new(false);
/// Signals that SQLCipher's setup started, then waits for the other open.
static WINDOW: Mutex<Option<(Sender<()>, Receiver<()>)>> = Mutex::new(None);

/// SQLite frees its initialization mutex once it reports itself initialized.
unsafe extern "C" fn free_mutex(mutex: *mut ffi::sqlite3_mutex) {
    // SAFETY: forwards SQLite's own call to its own implementation.
    unsafe { MUTEXES.get().unwrap().xMutexFree.unwrap()(mutex) };
    SQLITE_INITIALIZED.store(true, Ordering::SeqCst);
}

/// SQLCipher's setup starts by asking for the main mutex. Hold it up there.
unsafe extern "C" fn alloc_mutex(id: c_int) -> *mut ffi::sqlite3_mutex {
    let window = (id == ffi::SQLITE_MUTEX_STATIC_MASTER
        && SQLITE_INITIALIZED.load(Ordering::SeqCst))
    .then(|| WINDOW.lock().unwrap().take())
    .flatten();
    // The lock is free again here, so it cannot hold up the other open.
    if let Some((started, other_open)) = window {
        started.send(()).unwrap();
        // The other open must not get through, so this normally times out.
        if other_open.recv_timeout(Duration::from_secs(2)).is_ok() {
            OPEN_FINISHED_DURING_SETUP.store(true, Ordering::SeqCst);
        }
    }
    // SAFETY: forwards SQLite's own call to its own implementation.
    unsafe { MUTEXES.get().unwrap().xMutexAlloc.unwrap()(id) }
}

/// Make this process hit the gap between SQLite's initialization and
/// SQLCipher's, which is a few microseconds wide otherwise.
fn hold_sqlcipher_setup_open() -> (Receiver<()>, Sender<()>) {
    let (started, wait_started) = channel();
    let (opened, wait_opened) = channel();
    *WINDOW.lock().unwrap() = Some((started, wait_opened));
    // SAFETY: nothing else uses SQLite yet. Asking for a static mutex selects
    // the built-in methods without initializing SQLite, and SQLite copies the
    // methods it is given.
    unsafe {
        assert!(!ffi::sqlite3_mutex_alloc(ffi::SQLITE_MUTEX_STATIC_MASTER).is_null());
        let mut methods = std::mem::zeroed::<ffi::sqlite3_mutex_methods>();
        let read = ffi::sqlite3_config(ffi::SQLITE_CONFIG_GETMUTEX, &mut methods);
        assert_eq!(read, ffi::SQLITE_OK);
        assert!(MUTEXES.set(methods).is_ok());
        methods.xMutexAlloc = Some(alloc_mutex);
        methods.xMutexFree = Some(free_mutex);
        let installed = ffi::sqlite3_config(ffi::SQLITE_CONFIG_MUTEX, &methods);
        assert_eq!(installed, ffi::SQLITE_OK);
    }
    (wait_started, opened)
}

#[test]
fn concurrent_first_opens_wait_for_the_process_setup() {
    let (setup_started, opened) = hold_sqlcipher_setup_open();
    let dir = tempfile::tempdir().unwrap();
    let open = |name: &str| {
        SqliteAccountStorage::open_encrypted(
            dir.path().join(name),
            &SqlCipherKey::new("process setup test").unwrap(),
        )
    };

    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(|| open("first.sqlite"));
        setup_started.recv_timeout(Duration::from_secs(30)).unwrap();
        let second = open("second.sqlite");
        let _ = opened.send(());
        (first.join().unwrap(), second)
    });
    let _second = second.expect("an open during SQLCipher's setup");
    let _first = first.expect("the open that runs the setup");
    assert!(!OPEN_FINISHED_DURING_SETUP.load(Ordering::SeqCst));

    // SAFETY: this reads the compile options without modifying SQLite state.
    let statistics_off =
        unsafe { ffi::sqlite3_compileoption_used(c"DEFAULT_MEMSTATUS=0".as_ptr()) };
    assert_ne!(
        statistics_off, 0,
        "missing the bundled SQLite memory statistics default"
    );

    // SAFETY: a plain read of a process-wide counter.
    let counted = unsafe { ffi::sqlite3_memory_used() };
    assert_eq!(counted, 0, "SQLite was built with memory statistics on");
}
