//! Blocking calls from host threads and reentrant callbacks on a multithreaded Tokio runtime.

/// A callback can reenter its own runtime. Hand off the worker's other tasks before blocking.
pub fn block_on_handle<F: Future>(handle: &tokio::runtime::Handle, fut: F) -> F::Output {
    match tokio::runtime::Handle::try_current() {
        Ok(_) => tokio::task::block_in_place(|| handle.block_on(fut)),
        Err(_) => handle.block_on(fut),
    }
}

/// Join workers on host threads. An async caller cannot join its own runtime.
pub fn shutdown_client_runtime(runtime: tokio::runtime::Runtime) {
    if tokio::runtime::Handle::try_current().is_ok() {
        // Joining from an async context can panic or deadlock on our own
        // worker. Preserve the nonblocking escape hatch for that caller.
        runtime.shutdown_background();
    } else {
        // Host-thread free is a teardown barrier. In particular, database
        // destructors must finish before SQLCipher's process-exit cleanup.
        drop(runtime);
    }
}
