//! Every owned string, slice and handle passes through this allocator, including callback results.

use std::ffi::{CString, c_char};
use zeroize::Zeroize;

/// Release nested allocations without releasing the storage containing the mirror.
pub trait CFree {
    /// # Safety
    /// The mirror must own every referenced allocation. Call this at most once.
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

#[cfg(feature = "alloc-audit")]
use std::sync::atomic::{AtomicI64, Ordering};

#[cfg(feature = "alloc-audit")]
static LIVE: AtomicI64 = AtomicI64::new(0);

/// Process-wide count. Callers must serialize the complete allocation and free interval.
#[cfg(feature = "alloc-audit")]
pub fn live_allocations() -> i64 {
    LIVE.load(Ordering::SeqCst)
}

#[inline]
fn note_alloc() {
    #[cfg(feature = "alloc-audit")]
    LIVE.fetch_add(1, Ordering::SeqCst);
}

#[inline]
fn note_free() {
    #[cfg(feature = "alloc-audit")]
    assert!(
        LIVE.fetch_sub(1, Ordering::SeqCst) > 0,
        "alloc-audit: free without matching alloc"
    );
}

/// Convert an owned Rust string into an owned NUL-terminated C string.
///
/// Interior NULs are stripped from display text. Callers must reject them in
/// identifiers before conversion, since stripping one can change the target.
pub fn owned_c_string(value: String) -> *mut c_char {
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
pub unsafe fn free_c_string(ptr: *mut c_char) {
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
pub unsafe fn take_erased_c_string(ptr: *mut c_char) -> Option<Vec<u8>> {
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
pub unsafe fn free_secret_c_strings(ptr: *mut *mut c_char, len: usize) {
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
pub fn owned_opt_c_string(value: Option<String>) -> *mut c_char {
    value.map_or(std::ptr::null_mut(), owned_c_string)
}

/// Convert an owned `Vec<T>` of mirror values into an owned `(ptr, len)`
/// pair. Empty vectors become `(NULL, 0)` with no allocation.
pub fn owned_vec<T>(values: Vec<T>) -> (*mut T, usize) {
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
pub unsafe fn free_vec<T: CFree>(ptr: *mut T, len: usize) {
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
pub fn boxed<T>(value: T) -> *mut T {
    note_alloc();
    Box::into_raw(Box::new(value))
}

/// Retake an owned handle for custom teardown. NULL owns nothing.
///
/// # Safety
/// `ptr` must be NULL or an unfreed pointer from [`boxed`] with no outstanding borrows.
pub unsafe fn take_box<T>(ptr: *mut T) -> Option<Box<T>> {
    if ptr.is_null() {
        return None;
    }
    note_free();
    Some(unsafe { Box::from_raw(ptr) })
}

/// Release an opaque handle whose destructor owns its contents.
///
/// # Safety
/// The pointer must meet the requirements of [`take_box`].
pub unsafe fn free_plain<T>(ptr: *mut T) {
    drop(unsafe { take_box(ptr) });
}

/// Deep-free an owned result root. NULL is a no-op.
///
/// # Safety
/// The pointer must meet the requirements of [`take_box`]. Its contents must still own all nested allocations.
pub unsafe fn free_boxed<T: CFree>(ptr: *mut T) {
    if let Some(mut value) = unsafe { take_box(ptr) } {
        unsafe { value.free_in_place() };
    }
}

/// Run a deep-free at the ABI boundary under `catch_unwind`, so a panic in a
/// `Drop`/free path never unwinds into C (which is undefined behavior). Frees
/// return `void` and cannot report a status, so a caught panic is swallowed.
pub fn free_guard(body: impl FnOnce()) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
}

/// Convert an optional record into a nullable owned pointer.
pub fn boxed_opt<T>(value: Option<T>) -> *mut T {
    value.map_or(std::ptr::null_mut(), boxed)
}

/// Read a caller-supplied boolean. Booleans cross the ABI as `uint8_t`
/// because a Rust `bool` holding anything but 0 or 1 is undefined
/// behavior; any nonzero value is `true`, as in C.
pub fn c_bool(value: u8) -> bool {
    value != 0
}

/// Read an optional C boolean without constructing an invalid Rust bool.
pub fn c_optional_bool(present: u8, value: u8) -> Option<bool> {
    c_bool(present).then_some(c_bool(value))
}
