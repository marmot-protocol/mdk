//! Borrowed arguments and owned outputs for native entry points.
use crate::memory::{self, CFree};
use crate::{Status, set_last_error};
use std::ffi::{CStr, c_char};
use std::marker::PhantomData;

/// The binding supplies its published codes; this crate knows no numeric discriminants.
pub trait InputStatus: Status {
    const NULL_POINTER: Self;
    const INVALID_UTF8: Self;
}

/// Return an argument error from the enclosing status-returning boundary.
#[macro_export]
macro_rules! try_arg {
    ($expr:expr) => {
        match $expr {
            Ok(value) => value,
            Err(status) => return status,
        }
    };
}

/// Stateless helpers specialized to one binding's status and error types.
pub struct Boundary<S>(PhantomData<S>);

impl<S: InputStatus> Boundary<S> {
    fn null(detail: &'static str) -> S {
        set_last_error(detail);
        S::NULL_POINTER
    }

    /// # Safety
    /// A non-NULL pointer must be aligned and readable for the returned lifetime.
    pub unsafe fn borrowed<'a, T>(ptr: *const T) -> Result<&'a T, S> {
        unsafe { ptr.as_ref() }.ok_or_else(|| Self::null("required struct argument was NULL"))
    }

    /// NULL with zero length is empty. Do not construct a slice from a null pointer.
    /// # Safety
    /// For nonzero length a non-NULL pointer must cover a valid slice of `len` initialized
    /// elements, unmodified for the returned lifetime.
    pub unsafe fn borrowed_slice<'a, T>(
        ptr: *const T,
        len: usize,
        detail: &'static str,
    ) -> Result<&'a [T], S> {
        if len == 0 {
            return Ok(&[]);
        }
        if ptr.is_null() {
            return Err(Self::null(detail));
        }
        Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
    }

    /// # Safety
    /// A non-NULL pointer must designate a valid NUL-terminated C string for this call.
    pub unsafe fn required_str(ptr: *const c_char) -> Result<String, S> {
        if ptr.is_null() {
            return Err(Self::null("required string argument was NULL"));
        }
        unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .map(str::to_owned)
            .map_err(|_| {
                set_last_error("string argument was not valid UTF-8");
                S::INVALID_UTF8
            })
    }

    /// # Safety
    /// The pointer must satisfy [`Self::required_str`]. NULL means absent.
    pub unsafe fn optional_str(ptr: *const c_char) -> Result<Option<String>, S> {
        if ptr.is_null() {
            return Ok(None);
        }
        unsafe { Self::required_str(ptr) }.map(Some)
    }

    /// # Safety
    /// The array must satisfy [`Self::borrowed_slice`] and its entries [`Self::required_str`].
    pub unsafe fn str_array(ptr: *const *const c_char, len: usize) -> Result<Vec<String>, S> {
        unsafe { Self::borrowed_slice(ptr, len, "string array was NULL with nonzero length") }?
            .iter()
            .map(|&s| unsafe { Self::required_str(s) })
            .collect()
    }

    /// # Safety
    /// The array must satisfy [`Self::borrowed_slice`] for the duration of all conversions.
    pub unsafe fn struct_array<T, F, R>(ptr: *const T, len: usize, convert: F) -> Result<Vec<R>, S>
    where
        F: FnMut(&T) -> Result<R, S>,
    {
        unsafe { Self::borrowed_slice(ptr, len, "struct array was NULL with nonzero length") }?
            .iter()
            .map(convert)
            .collect()
    }

    /// # Safety
    /// The buffer must satisfy [`Self::borrowed_slice`] for this call.
    pub unsafe fn byte_array(ptr: *const u8, len: usize) -> Result<Vec<u8>, S> {
        unsafe { Self::optional_byte_array(ptr, len) }.map(Option::unwrap_or_default)
    }

    /// # Safety
    /// The buffer must satisfy [`Self::borrowed_slice`] for this call.
    pub unsafe fn optional_byte_array(ptr: *const u8, len: usize) -> Result<Option<Vec<u8>>, S> {
        let detail = "byte buffer was NULL with nonzero length";
        unsafe { Self::optional_array(ptr, len, detail, <[_]>::to_vec) }
    }

    /// Read C booleans as bytes. Every nonzero byte means true.
    /// # Safety
    /// The array must satisfy [`Self::borrowed_slice`] for this call.
    pub unsafe fn optional_bool_array(ptr: *const u8, len: usize) -> Result<Option<Vec<bool>>, S> {
        let detail = "boolean array was NULL with nonzero length";
        unsafe {
            Self::optional_array(ptr, len, detail, |bytes| {
                bytes.iter().copied().map(memory::c_bool).collect()
            })
        }
    }

    /// # Safety
    /// The array must satisfy [`Self::borrowed_slice`] for this call.
    pub unsafe fn opt_num_array<T: Copy>(ptr: *const T, len: usize) -> Result<Option<Vec<T>>, S> {
        let detail = "scalar array was NULL with nonzero length";
        unsafe { Self::optional_array(ptr, len, detail, <[_]>::to_vec) }
    }

    /// Only (NULL, 0) means absent. A non-NULL empty array is present.
    /// # Safety
    /// The array must satisfy [`Self::borrowed_slice`] for this call.
    unsafe fn optional_array<T, U>(
        ptr: *const T,
        len: usize,
        detail: &'static str,
        convert: impl FnOnce(&[T]) -> Vec<U>,
    ) -> Result<Option<Vec<U>>, S> {
        let values = unsafe { Self::borrowed_slice(ptr, len, detail) }?;
        Ok((!ptr.is_null()).then(|| convert(values)))
    }

    /// Check without initializing an enum that has no default value.
    pub fn check_out<T>(out: *mut T) -> Result<(), S> {
        if out.is_null() {
            return Err(Self::null("out-pointer argument was NULL"));
        }
        Ok(())
    }

    /// Clear a required output before a mutation, blocking call or dequeue.
    /// # Safety
    /// A non-NULL output must be writable and aligned for `T`.
    pub unsafe fn preflight<T: Default>(out: *mut T) -> Result<(), S> {
        unsafe { Self::write_out(out, T::default()) }
    }

    /// # Safety
    /// A non-NULL output must be writable and aligned for `T`.
    pub unsafe fn write_out<T>(out: *mut T, value: T) -> Result<(), S> {
        Self::check_out(out)?;
        unsafe { out.write(value) };
        Ok(())
    }

    /// Convert only after checking the destination. An error never allocates a C result.
    /// # Safety
    /// A non-NULL output must be writable and aligned for `U`.
    pub unsafe fn deliver<T, U>(
        result: Result<T, S::Error>,
        out: *mut U,
        convert: impl FnOnce(T) -> U,
    ) -> S {
        let value = try_arg!(result.map_err(|e| S::from_error(&e)));
        try_arg!(Self::check_out(out));
        unsafe { out.write(convert(value)) };
        S::OK
    }

    /// Absence is a successful NULL output, not a closed stream.
    /// # Safety
    /// A non-NULL output must be writable and aligned for a pointer to `U`.
    pub unsafe fn deliver_record<T, U: From<T> + CFree>(
        result: Result<Option<T>, S::Error>,
        out: *mut *mut U,
    ) -> S {
        unsafe { Self::deliver(result, out, |value| memory::boxed_opt(value.map(U::from))) }
    }

    /// # Safety
    /// A non-NULL output must be writable and aligned for a string pointer.
    pub unsafe fn deliver_string(
        result: Result<Option<String>, S::Error>,
        out: *mut *mut c_char,
    ) -> S {
        unsafe { Self::deliver(result, out, memory::owned_opt_c_string) }
    }

    /// Empty bytes and absent bytes both produce (NULL, 0); `found` distinguishes them.
    /// # Safety
    /// Each non-NULL output must be writable, aligned and disjoint from the other outputs.
    pub unsafe fn deliver_bytes(
        result: Result<Option<Vec<u8>>, S::Error>,
        found: Option<*mut u8>,
        data: *mut *mut u8,
        len: *mut usize,
    ) -> S {
        let bytes = try_arg!(result.map_err(|e| S::from_error(&e)));
        try_arg!(Self::check_out(data));
        try_arg!(Self::check_out(len));
        if let Some(found) = found {
            try_arg!(unsafe { Self::write_out(found, u8::from(bytes.is_some())) });
        }
        let (ptr, size) = memory::owned_vec(bytes.unwrap_or_default());
        unsafe {
            data.write(ptr);
            len.write(size);
        }
        S::OK
    }

    pub fn finish(result: Result<(), S::Error>) -> S {
        result.map_or_else(|e| S::from_error(&e), |()| S::OK)
    }
}
