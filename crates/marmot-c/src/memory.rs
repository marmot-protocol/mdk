//! Allocation and ownership helpers for the C ABI.
//!
//! Every heap object that crosses the boundary is created and destroyed
//! through this module so the `alloc-audit` test feature can prove that
//! deep-free implementations release everything they allocate.
//!
//! Ownership rules (documented in `marmot.h`):
//! - Strings returned as bare `char *` are freed with `marmot_string_free`.
//! - Structs returned by pointer are freed only with their type's
//!   `marmot_*_free` function, which deep-frees every field. Callers never
//!   free fields individually.
//! - `(ptr, len)` array fields are owned by their parent struct.

use std::ffi::{CString, c_char};
use zeroize::Zeroize;

/// Deep-free for a `#[repr(C)]` mirror type: release every owned pointer
/// reachable from `self` without freeing `self`'s own storage.
///
/// # Safety
/// Must be called at most once per value, and only on values produced by
/// this crate's conversion code.
pub(crate) trait CFree {
    unsafe fn free_in_place(&mut self);
}

/// Scalar fields need no freeing; blanket impls keep generated code uniform.
macro_rules! no_free {
    ($($ty:ty),* $(,)?) => {
        $(impl CFree for $ty {
            unsafe fn free_in_place(&mut self) {}
        })*
    };
}
no_free!(bool, u8, u16, u32, u64, i8, i16, i32, i64, usize, f32, f64);

/// Owned C strings inside `(ptr, len)` arrays (e.g. `Vec<String>` mirrors).
impl CFree for *mut c_char {
    unsafe fn free_in_place(&mut self) {
        unsafe { free_c_string(*self) };
    }
}

pub(crate) mod audit {
    #[cfg(test)]
    use std::cell::Cell;
    #[cfg(feature = "alloc-audit")]
    use std::sync::atomic::{AtomicI64, Ordering};
    #[cfg(test)]
    use std::sync::{Mutex, MutexGuard};

    #[cfg(feature = "alloc-audit")]
    static LIVE: AtomicI64 = AtomicI64::new(0);

    /// The live-allocation counter is process-global, so allocating tests
    /// in different modules race each other when the harness runs them in
    /// parallel. Every allocating test takes this lock around its
    /// convert→assert→free window (with or without the alloc-audit
    /// feature, so test code needs no feature-conditional locking).
    #[cfg(test)]
    static LOCK: Mutex<()> = Mutex::new(());

    #[cfg(test)]
    pub(crate) fn test_lock() -> TestLockGuard {
        let guard = LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        HOLDS_TEST_LOCK.with(|held| held.set(true));
        TestLockGuard { _guard: guard }
    }

    #[cfg(test)]
    thread_local! {
        static HOLDS_TEST_LOCK: Cell<bool> = const { Cell::new(false) };
    }

    /// Held for an allocating test's convert→assert→free window; records on
    /// its thread that the lock is held so `live_allocations` can refuse
    /// unlocked reads.
    #[cfg(test)]
    pub(crate) struct TestLockGuard {
        _guard: MutexGuard<'static, ()>,
    }

    #[cfg(test)]
    impl Drop for TestLockGuard {
        fn drop(&mut self) {
            HOLDS_TEST_LOCK.with(|held| held.set(false));
        }
    }

    #[cfg(feature = "alloc-audit")]
    pub(crate) fn on_alloc() {
        LIVE.fetch_add(1, Ordering::SeqCst);
    }

    #[cfg(feature = "alloc-audit")]
    pub(crate) fn on_free() {
        let prev = LIVE.fetch_sub(1, Ordering::SeqCst);
        assert!(prev > 0, "alloc-audit: free without matching alloc");
    }

    /// Number of live FFI allocations. Tests assert this returns to its
    /// starting value after a convert→free roundtrip.
    ///
    /// Panics unless the calling thread holds [`test_lock`]: an unlocked
    /// read also counts allocations made by tests running in parallel, which
    /// fails only when a race lands.
    #[cfg(all(test, feature = "alloc-audit"))]
    pub(crate) fn live_allocations() -> i64 {
        assert!(
            HOLDS_TEST_LOCK.with(Cell::get),
            "alloc-audit: take audit::test_lock() before reading live_allocations()"
        );
        LIVE.load(Ordering::SeqCst)
    }

    /// `live_allocations` for a callback thread (e.g. a tokio worker running
    /// an `extern "C"` callback) whose test thread holds [`test_lock`] while
    /// it waits on the callback. Panics if no thread holds the lock.
    #[cfg(all(test, feature = "alloc-audit"))]
    pub(crate) fn live_allocations_from_callback() -> i64 {
        assert!(
            matches!(LOCK.try_lock(), Err(std::sync::TryLockError::WouldBlock)),
            "alloc-audit: the waiting test thread must hold audit::test_lock()"
        );
        LIVE.load(Ordering::SeqCst)
    }
}

#[inline]
fn note_alloc() {
    #[cfg(feature = "alloc-audit")]
    audit::on_alloc();
}

#[inline]
fn note_free() {
    #[cfg(feature = "alloc-audit")]
    audit::on_free();
}

/// Convert an owned Rust string into an owned NUL-terminated C string.
///
/// The typed DTO surfaces never produce interior NUL bytes; if one ever
/// appears (a bug upstream of this helper) it is stripped rather than
/// truncating the payload or panicking across the boundary. That strip is
/// safe where it cannot change what a record identifies: identity-bearing
/// strings (a coordinate's `d`, key/id hex) must validate before
/// converting and reject what a NUL-terminated C string cannot carry
/// unaltered — see `types/reference.rs`. Untrusted display text (message
/// plaintext across events, markdown and lists) tolerates the strip: a
/// dropped glyph is lossy output, never a different identity.
pub(crate) fn owned_c_string(value: String) -> *mut c_char {
    let cstring = CString::new(value).unwrap_or_else(|err| {
        let mut bytes = err.into_vec();
        bytes.retain(|&b| b != 0);
        CString::new(bytes).expect("NUL bytes were just stripped")
    });
    note_alloc();
    cstring.into_raw()
}

/// Free a string produced by [`owned_c_string`]. NULL is a no-op.
///
/// # Safety
/// `ptr` must be NULL or a pointer returned by [`owned_c_string`] that has
/// not been freed already.
pub(crate) unsafe fn free_c_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    note_free();
    drop(unsafe { CString::from_raw(ptr) });
}

/// Retake an owned secret C string and erase its still-live allocation.
/// The caller drops the returned byte buffer to release that allocation.
/// NULL has no allocation to retake.
///
/// # Safety
/// `ptr` must be NULL or an unmodified, unfreed pointer returned by
/// [`owned_c_string`]. Ownership transfers to the returned buffer.
pub(crate) unsafe fn take_erased_c_string(ptr: *mut c_char) -> Option<Vec<u8>> {
    if ptr.is_null() {
        return None;
    }
    // Recover the original allocation length before introducing interior NULs.
    let mut bytes = unsafe { CString::from_raw(ptr) }.into_bytes_with_nul();
    bytes.as_mut_slice().zeroize();
    note_free();
    Some(bytes)
}

/// Erase and free owned secret strings, then release their pointer array.
///
/// # Safety
/// `(ptr, len)` must be an unmodified, unfreed pair produced by
/// [`owned_vec`] from pointers produced by [`owned_c_string`].
pub(crate) unsafe fn free_secret_c_strings(ptr: *mut *mut c_char, len: usize) {
    if ptr.is_null() {
        return;
    }
    for word in unsafe { std::slice::from_raw_parts_mut(ptr, len) } {
        let owned = std::mem::replace(word, std::ptr::null_mut());
        drop(unsafe { take_erased_c_string(owned) });
    }
    // The consumed NULL slots have nothing left for ordinary string CFree.
    unsafe { free_vec(ptr, len) };
}

/// Convert `Option<String>` into a nullable owned C string.
pub(crate) fn owned_opt_c_string(value: Option<String>) -> *mut c_char {
    value.map_or(std::ptr::null_mut(), owned_c_string)
}

/// Convert an owned `Vec<T>` of mirror values into an owned `(ptr, len)`
/// pair. Empty vectors become `(NULL, 0)` with no allocation.
pub(crate) fn owned_vec<T>(values: Vec<T>) -> (*mut T, usize) {
    if values.is_empty() {
        return (std::ptr::null_mut(), 0);
    }
    let len = values.len();
    note_alloc();
    let ptr = Box::into_raw(values.into_boxed_slice()) as *mut T;
    (ptr, len)
}

/// Deep-free a `(ptr, len)` pair produced by [`owned_vec`]: free each
/// element in place, then release the slice. `(NULL, 0)` is a no-op.
///
/// # Safety
/// `(ptr, len)` must be exactly as returned by [`owned_vec`] and not freed
/// already.
pub(crate) unsafe fn free_vec<T: CFree>(ptr: *mut T, len: usize) {
    if ptr.is_null() {
        return;
    }
    note_free();
    let mut boxed = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
    for item in boxed.iter_mut() {
        unsafe { item.free_in_place() };
    }
    drop(boxed);
}

/// Move a mirror value to the heap and hand ownership to C.
pub(crate) fn boxed<T>(value: T) -> *mut T {
    note_alloc();
    Box::into_raw(Box::new(value))
}

/// Deep-free a heap value produced by [`boxed`]. NULL is a no-op.
///
/// # Safety
/// `ptr` must be NULL or a pointer returned by [`boxed`] that has not been
/// freed already.
pub(crate) unsafe fn free_boxed<T: CFree>(ptr: *mut T) {
    if ptr.is_null() {
        return;
    }
    note_free();
    let mut boxed = unsafe { Box::from_raw(ptr) };
    unsafe { boxed.free_in_place() };
    drop(boxed);
}

/// Run a deep-free at the ABI boundary under `catch_unwind`, so a panic in a
/// `Drop`/free path never unwinds into C (which is undefined behavior). Frees
/// return `void` and cannot report a status, so a caught panic is swallowed.
pub(crate) fn free_guard(body: impl FnOnce()) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
}

/// Convert an optional record into a nullable owned pointer.
pub(crate) fn boxed_opt<T>(value: Option<T>) -> *mut T {
    value.map_or(std::ptr::null_mut(), boxed)
}

/// Read a caller-supplied boolean. Booleans cross the ABI as `uint8_t`
/// because a Rust `bool` holding anything but 0 or 1 is undefined
/// behavior; any nonzero value is `true`, as in C.
pub(crate) fn c_bool(value: u8) -> bool {
    value != 0
}

/// Read an optional C boolean without constructing an invalid Rust bool.
pub(crate) fn c_optional_bool(present: u8, value: u8) -> Option<bool> {
    c_bool(present).then_some(c_bool(value))
}

/// Read a borrowed C string argument into an owned Rust `String`.
///
/// # Safety
/// `ptr` must be NULL or a valid NUL-terminated string.
pub(crate) unsafe fn required_str(ptr: *const c_char) -> Result<String, crate::MarmotStatus> {
    if ptr.is_null() {
        crate::status::set_last_error("required string argument was NULL");
        return Err(crate::MarmotStatus::NullPointer);
    }
    match unsafe { std::ffi::CStr::from_ptr(ptr) }.to_str() {
        Ok(s) => Ok(s.to_owned()),
        Err(_) => {
            crate::status::set_last_error("string argument was not valid UTF-8");
            Err(crate::MarmotStatus::InvalidUtf8)
        }
    }
}

/// Read a nullable C string argument into `Option<String>`.
///
/// # Safety
/// `ptr` must be NULL or a valid NUL-terminated string.
pub(crate) unsafe fn optional_str(
    ptr: *const c_char,
) -> Result<Option<String>, crate::MarmotStatus> {
    if ptr.is_null() {
        return Ok(None);
    }
    unsafe { required_str(ptr) }.map(Some)
}

/// Read a borrowed `(ptr, len)` array of C strings into `Vec<String>`.
/// `(NULL, 0)` is an empty list; NULL with a nonzero length is an error.
///
/// # Safety
/// When non-NULL, `ptr` must point to `len` valid NUL-terminated strings.
pub(crate) unsafe fn str_array(
    ptr: *const *const c_char,
    len: usize,
) -> Result<Vec<String>, crate::MarmotStatus> {
    if ptr.is_null() {
        if len == 0 {
            return Ok(Vec::new());
        }
        crate::status::set_last_error("string array was NULL with nonzero length");
        return Err(crate::MarmotStatus::NullPointer);
    }
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(unsafe { required_str(*ptr.add(i)) }?);
    }
    Ok(out)
}

/// Read a nullable borrowed `(ptr, len)` array of scalars. NULL with
/// length 0 is "unset" (`None`), not an empty list; NULL with a nonzero
/// length is an error.
///
/// # Safety
/// When non-NULL, `ptr` must point to `len` valid values.
pub(crate) unsafe fn opt_num_array<T: Copy>(
    ptr: *const T,
    len: usize,
) -> Result<Option<Vec<T>>, crate::MarmotStatus> {
    if ptr.is_null() {
        if len == 0 {
            return Ok(None);
        }
        crate::status::set_last_error("scalar array was NULL with nonzero length");
        return Err(crate::MarmotStatus::NullPointer);
    }
    Ok(Some(
        unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_c_boolean_keeps_absent_false_and_true_distinct() {
        for (present, value, expected) in [
            (0, 0, None),
            (0, 255, None),
            (1, 0, Some(false)),
            (255, 0, Some(false)),
            (1, 1, Some(true)),
            (1, 255, Some(true)),
        ] {
            assert_eq!(c_optional_bool(present, value), expected);
        }
    }

    #[test]
    fn string_roundtrip_strips_interior_nul() {
        let _guard = crate::memory::audit::test_lock();
        let ptr = owned_c_string("a\0b".to_string());
        let text = unsafe { std::ffi::CStr::from_ptr(ptr) }.to_str().unwrap();
        assert_eq!(text, "ab");
        unsafe { free_c_string(ptr) };
    }

    #[test]
    fn free_guard_swallows_panics() {
        // A panic in a free/Drop path must never escape (unwinding into C is
        // UB). free_guard catches it; the test passing means it did not
        // propagate.
        free_guard(|| panic!("boom in a free path"));
    }

    #[test]
    fn empty_vec_is_null_without_allocation() {
        let _guard = crate::memory::audit::test_lock();
        let (ptr, len) = owned_vec::<u64>(Vec::new());
        assert!(ptr.is_null());
        assert_eq!(len, 0);
        unsafe { free_vec(ptr, len) };
    }

    #[cfg(feature = "alloc-audit")]
    #[test]
    fn audit_balance_returns_to_zero() {
        let _guard = crate::memory::audit::test_lock();
        let start = audit::live_allocations();
        let ptr = owned_c_string("hello".to_string());
        let (vec_ptr, vec_len) = owned_vec(vec![1u64, 2, 3]);
        let boxed_ptr = boxed(7u64);
        assert_eq!(audit::live_allocations(), start + 3);
        unsafe {
            free_c_string(ptr);
            free_vec(vec_ptr, vec_len);
            free_boxed(boxed_ptr);
        }
        assert_eq!(audit::live_allocations(), start);
    }

    #[test]
    fn borrowed_inputs_preserve_null_empty_utf8_and_array_shapes() {
        use crate::MarmotStatus;
        let invalid = [0xffu8, 0];
        let values = [c"alpha".as_ptr(), c"".as_ptr(), c"🦀".as_ptr()];
        unsafe {
            assert_eq!(
                required_str(std::ptr::null()),
                Err(MarmotStatus::NullPointer)
            );
            assert_eq!(
                required_str(invalid.as_ptr().cast()),
                Err(MarmotStatus::InvalidUtf8)
            );
            assert_eq!(required_str(c"".as_ptr()), Ok(String::new()));
            assert_eq!(optional_str(std::ptr::null()), Ok(None));
            assert_eq!(optional_str(c"".as_ptr()), Ok(Some(String::new())));
            assert_eq!(
                optional_str(invalid.as_ptr().cast()),
                Err(MarmotStatus::InvalidUtf8)
            );
            assert_eq!(str_array(std::ptr::null(), 0), Ok(vec![]));
            assert_eq!(
                str_array(std::ptr::null(), 1),
                Err(MarmotStatus::NullPointer)
            );
            assert_eq!(str_array(values.as_ptr(), 0), Ok(vec![]));
            assert_eq!(
                str_array(values.as_ptr(), values.len()),
                Ok(vec!["alpha".into(), "".into(), "🦀".into()])
            );
            assert_eq!(
                str_array([std::ptr::null()].as_ptr(), 1),
                Err(MarmotStatus::NullPointer)
            );
            assert_eq!(
                str_array([invalid.as_ptr().cast()].as_ptr(), 1),
                Err(MarmotStatus::InvalidUtf8)
            );
            let numbers = [0u64, u64::MAX];
            assert_eq!(opt_num_array::<u64>(std::ptr::null(), 0), Ok(None));
            assert_eq!(
                opt_num_array::<u64>(std::ptr::null(), 1),
                Err(MarmotStatus::NullPointer)
            );
            assert_eq!(opt_num_array(numbers.as_ptr(), 0), Ok(Some(vec![])));
            assert_eq!(
                opt_num_array(numbers.as_ptr(), numbers.len()),
                Ok(Some(numbers.to_vec()))
            );
        }
    }
}
