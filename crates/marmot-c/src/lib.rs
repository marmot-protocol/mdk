//! C ABI bindings for the Marmot app runtime.
//!
//! This crate exposes the same surface as `marmot-uniffi` (the single
//! source of truth for FFI DTO shapes) through a stable C ABI:
//!
//! - Opaque handles: [`MarmotClient`] plus one handle per subscription.
//! - Every runtime record/enum has a `#[repr(C)]` mirror in [`types`],
//!   converted from the `…Ffi` types and released by a deep-free.
//! - Blocking calls: async runtime methods run on an embedded multi-thread
//!   tokio runtime via `block_on`. Push-based surfaces (subscriptions)
//!   additionally offer callback registration.
//! - Errors: fallible functions return [`MarmotStatus`]; detail text for
//!   the current thread's most recent failure comes from
//!   [`marmot_last_error_message`].
//!
//! The C header `include/marmot.h` is generated with cbindgen (`just
//! c-header`). CI builds and smoke-tests it against the native library.

include!(concat!(env!("OUT_DIR"), "/src/generated.rs"));

// Keep test modules visible to rustfmt without expanding the generated root.
#[cfg(test)]
#[path = "deployment/tests.rs"]
mod deployment_tests;
#[cfg(test)]
#[path = "nip46/tests.rs"]
mod nip46_tests;
#[cfg(test)]
#[path = "secret_store/tests.rs"]
mod secret_store_tests;
#[cfg(test)]
#[path = "status/tests.rs"]
mod status_tests;
#[cfg(test)]
#[path = "subscriptions/tests.rs"]
mod subscriptions_tests;
#[cfg(test)]
#[path = "tests/client.rs"]
mod tests;
#[cfg(test)]
#[path = "tests/mod.rs"]
mod type_tests;
