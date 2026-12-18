use crate::Status;
use std::cell::RefCell;
use std::panic::AssertUnwindSafe;

thread_local! {
    static LAST_ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Record the detail string for the current thread's most recent failure.
pub fn set_last_error(message: impl Into<String>) {
    LAST_ERROR.with(|slot| *slot.borrow_mut() = Some(message.into()));
}

/// Take (and clear) the current thread's most recent failure detail.
pub fn take_last_error() -> Option<String> {
    LAST_ERROR.with(|slot| slot.borrow_mut().take())
}

/// Catch a panic before it crosses the native boundary and save the detail on this thread.
pub fn ffi_guard<S: Status>(body: impl FnOnce() -> S) -> S {
    match std::panic::catch_unwind(AssertUnwindSafe(body)) {
        Ok(status) => status,
        Err(panic) => {
            let detail = panic
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "panic at FFI boundary".to_string());
            set_last_error(detail);
            S::PANIC_CAUGHT
        }
    }
}
