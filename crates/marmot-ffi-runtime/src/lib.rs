//! Allocation, error handling and async execution for native bindings.

mod abi;
mod blocking;
mod callbacks;
mod errors;
pub mod memory;

pub use abi::{Boundary, InputStatus};
pub use blocking::{block_on_handle, shutdown_client_runtime};
pub use callbacks::{Subscription, spawn_stream};
pub use errors::{ffi_guard, set_last_error, take_last_error};

/// The binding assigns numeric codes and converts its own errors.
pub trait Status: Copy + Send + Sync + 'static {
    type Error;
    const OK: Self;
    const TIMEOUT: Self;
    const CLOSED: Self;
    const CALLBACK_BUSY: Self;
    const PANIC_CAUGHT: Self;
    fn from_error(error: &Self::Error) -> Self;
}
