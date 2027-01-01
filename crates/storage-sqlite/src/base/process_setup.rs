//! The process-wide SQLite setup, and the only way this workspace's shipped
//! code opens a connection.

use std::ffi::c_int;
use std::path::Path;
use std::sync::OnceLock;

use rusqlite::{Connection, Error, OpenFlags, Result, ffi};

/// Complete `sqlite3_initialize` once, before the process opens its first
/// connection, while other openers wait.
///
/// SQLite reports itself initialized before SQLCipher is, so a connection that
/// another thread opens in between cannot be keyed (mdk#3633). For the same
/// reason every open returns the error of a failed setup: SQLite would report
/// only the first.
fn set_up_sqlite() -> Result<()> {
    static SETUP: OnceLock<c_int> = OnceLock::new();
    let initialized = *SETUP.get_or_init(|| {
        sqlcipher_crypto::ensure_linked();
        // SAFETY: a lookup in SQLite's constant list of build options.
        let statistics_off =
            unsafe { ffi::sqlite3_compileoption_used(c"DEFAULT_MEMSTATUS=0".as_ptr()) };
        if statistics_off == 0 {
            // Everything still works, only slower.
            tracing::info!(
                target: "storage_sqlite::base::process_setup",
                method = "set_up_sqlite",
                "SQLite was built with memory statistics on; accounts open slowly in parallel",
            );
        }
        // SAFETY: no preconditions; it is safe to call from any thread.
        unsafe { ffi::sqlite3_initialize() }
    });
    if initialized == ffi::SQLITE_OK {
        Ok(())
    } else {
        Err(Error::SqliteFailure(ffi::Error::new(initialized), None))
    }
}

/// [`Connection::open`], after the process-wide setup.
pub fn open_sqlite(path: impl AsRef<Path>) -> Result<Connection> {
    set_up_sqlite()?;
    Connection::open(path)
}

/// [`Connection::open_with_flags`], after the process-wide setup.
pub(crate) fn open_sqlite_with_flags(
    path: impl AsRef<Path>,
    flags: OpenFlags,
) -> Result<Connection> {
    set_up_sqlite()?;
    Connection::open_with_flags(path, flags)
}

/// [`Connection::open_in_memory`], after the process-wide setup.
pub fn open_sqlite_in_memory() -> Result<Connection> {
    set_up_sqlite()?;
    Connection::open_in_memory()
}
