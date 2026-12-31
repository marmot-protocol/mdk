//! Custom SQLCipher cryptographic provider backed by RustCrypto and `getrandom`.
//!
//! SQLCipher calls [`mdk_sqlcipher_provider_setup`] during `sqlcipher_extra_init`
//! when `libsqlite3-sys` compiles SQLCipher with
//! `-DSQLCIPHER_CRYPTO_CUSTOM=mdk_sqlcipher_provider_setup` (the default in
//! MDK's vendored `libsqlite3-sys` build script).
//!
//! This replaces vendored OpenSSL for SQLCipher with the RustCrypto primitives
//! MDK already ships:
//! - AES-256-CBC (no padding) via `aes 0.9` (runtime AES-NI / VAES on x86_64,
//!   ARMv8 AES-CE on aarch64, constant-time fixslice fallback) + `cbc 0.2`, both
//!   compiled with `zeroize`
//! - HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512 via `hmac 0.13` + `sha1 0.11` /
//!   `sha2 0.11`
//! - PBKDF2-HMAC-SHA1 / SHA256 / SHA512 via `pbkdf2 0.13`
//! - CSPRNG via OS `getrandom 0.4`
//!
//! Keeping the provider in its own leaf crate lets `[profile.dev]` compile it
//! at `opt-level = 3` (matching `libsqlite3-sys`), so generic RustCrypto
//! monomorphizations run at full speed in dev and test builds without slowing
//! incremental rebuilds of `storage-sqlite`.
//!
//! Every `extern "C"` callback validates pointers and lengths, handles in-place
//! buffer aliasing (`in == out`) safely, and catches panics before crossing the
//! C ABI boundary.

use std::ffi::{c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;

use aes::Aes256;
use aes::cipher::consts::U16;
use aes::cipher::inout::InOutBuf;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hmac::{Hmac, KeyInit as _, Mac as _};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

const SQLITE_OK: c_int = 0;
const SQLITE_ERROR: c_int = 1;

const SQLCIPHER_DECRYPT: c_int = 0;
const SQLCIPHER_ENCRYPT: c_int = 1;

const SQLCIPHER_HMAC_SHA1: c_int = 0;
const SQLCIPHER_HMAC_SHA256: c_int = 1;
const SQLCIPHER_HMAC_SHA512: c_int = 2;

const SQLCIPHER_PBKDF2_HMAC_SHA1: c_int = 0;
const SQLCIPHER_PBKDF2_HMAC_SHA256: c_int = 1;
const SQLCIPHER_PBKDF2_HMAC_SHA512: c_int = 2;

const AES256_KEY_BYTES: usize = 32;
const AES_IV_BYTES: usize = 16;
const AES_BLOCK_BYTES: usize = 16;

const SHA1_DIGEST_BYTES: usize = 20;
const SHA256_DIGEST_BYTES: usize = 32;
const SHA512_DIGEST_BYTES: usize = 64;

const PROVIDER_NAME: &std::ffi::CStr = c"rustcrypto";
const PROVIDER_VERSION: &std::ffi::CStr = c"mdk-rustcrypto-1";
const CIPHER_NAME: &std::ffi::CStr = c"aes-256-cbc";

/// C ABI layout of `struct sqlcipher_provider` from SQLCipher 4.20.0
/// (`sqlcipher.c`, 18 pointer-sized fields).
#[repr(C)]
pub struct SqlCipherProvider {
    pub init: Option<unsafe extern "C" fn() -> c_int>,
    pub shutdown: Option<unsafe extern "C" fn()>,
    pub get_provider_name: Option<unsafe extern "C" fn(ctx: *mut c_void) -> *const c_char>,
    pub add_random: Option<
        unsafe extern "C" fn(ctx: *mut c_void, buffer: *const c_void, length: c_int) -> c_int,
    >,
    pub random:
        Option<unsafe extern "C" fn(ctx: *mut c_void, buffer: *mut c_void, length: c_int) -> c_int>,
    pub hmac: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            algorithm: c_int,
            hmac_key: *const u8,
            key_sz: c_int,
            in_ptr: *const u8,
            in_sz: c_int,
            in2_ptr: *const u8,
            in2_sz: c_int,
            out: *mut u8,
        ) -> c_int,
    >,
    pub kdf: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            algorithm: c_int,
            pass: *const u8,
            pass_sz: c_int,
            salt: *const u8,
            salt_sz: c_int,
            workfactor: c_int,
            key_sz: c_int,
            key: *mut u8,
        ) -> c_int,
    >,
    pub cipher: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            mode: c_int,
            key: *const u8,
            key_sz: c_int,
            iv: *const u8,
            in_ptr: *const u8,
            in_sz: c_int,
            out: *mut u8,
        ) -> c_int,
    >,
    pub get_cipher: Option<unsafe extern "C" fn(ctx: *mut c_void) -> *const c_char>,
    pub get_key_sz: Option<unsafe extern "C" fn(ctx: *mut c_void) -> c_int>,
    pub get_iv_sz: Option<unsafe extern "C" fn(ctx: *mut c_void) -> c_int>,
    pub get_block_sz: Option<unsafe extern "C" fn(ctx: *mut c_void) -> c_int>,
    pub get_hmac_sz: Option<unsafe extern "C" fn(ctx: *mut c_void, algorithm: c_int) -> c_int>,
    pub ctx_init: Option<unsafe extern "C" fn(ctx: *mut *mut c_void) -> c_int>,
    pub ctx_free: Option<unsafe extern "C" fn(ctx: *mut *mut c_void) -> c_int>,
    pub fips_status: Option<unsafe extern "C" fn(ctx: *mut c_void) -> c_int>,
    pub get_provider_version: Option<unsafe extern "C" fn(ctx: *mut c_void) -> *const c_char>,
    pub next: *mut SqlCipherProvider,
}

/// Keeps `mdk_sqlcipher_provider_setup` live in every binary and staticlib that
/// links `sqlcipher-crypto`, so GNU `ld` / `lld` / Apple `ld64` always resolve
/// the symbol referenced by `libsqlite3.a`.
#[used]
static KEEP_SQLCIPHER_PROVIDER_SETUP: unsafe extern "C" fn(*mut SqlCipherProvider) -> c_int =
    mdk_sqlcipher_provider_setup;

/// Explicit linker anchor called from `storage-sqlite` connection setup so
/// archive loading and dead-code stripping never drop this object file before
/// `libsqlite3-sys` resolves `mdk_sqlcipher_provider_setup`.
#[inline(never)]
pub fn ensure_linked() {
    std::hint::black_box(mdk_sqlcipher_provider_setup as *const ());
}

/// Entrypoint invoked by SQLCipher (`-DSQLCIPHER_CRYPTO_CUSTOM=mdk_sqlcipher_provider_setup`)
/// to populate the active `sqlcipher_provider` vtable.
///
/// # Safety
/// `p` must either be null (in which case `SQLITE_ERROR` is returned) or point
/// to a valid, writable `sqlcipher_provider` allocation owned by SQLCipher.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mdk_sqlcipher_provider_setup(p: *mut SqlCipherProvider) -> c_int {
    if p.is_null() {
        return SQLITE_ERROR;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `p` was checked non-null and SQLCipher allocates a full
        // `sizeof(sqlcipher_provider)` struct before calling setup.
        unsafe {
            *p = SqlCipherProvider {
                init: None,
                shutdown: None,
                get_provider_name: Some(provider_get_name),
                add_random: Some(provider_add_random),
                random: Some(provider_random),
                hmac: Some(provider_hmac),
                kdf: Some(provider_kdf),
                cipher: Some(provider_cipher),
                get_cipher: Some(provider_get_cipher),
                get_key_sz: Some(provider_get_key_sz),
                get_iv_sz: Some(provider_get_iv_sz),
                get_block_sz: Some(provider_get_block_sz),
                get_hmac_sz: Some(provider_get_hmac_sz),
                ctx_init: Some(provider_ctx_init),
                ctx_free: Some(provider_ctx_free),
                fips_status: Some(provider_fips_status),
                get_provider_version: Some(provider_get_version),
                next: ptr::null_mut(),
            };
        }
        SQLITE_OK
    }));
    result.unwrap_or(SQLITE_ERROR)
}

/// Converts a C `(ptr, len)` pair into a byte slice, returning `Some(&[])`
/// without dereferencing `ptr` when `len == 0` and `None` on negative length or
/// null pointer with positive length.
unsafe fn raw_slice<'a>(ptr: *const u8, len: c_int) -> Option<&'a [u8]> {
    let len = usize::try_from(len).ok()?;
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: caller guarantees `ptr` is valid for reads of `len` bytes.
    Some(unsafe { slice::from_raw_parts(ptr, len) })
}

/// Converts a C `(ptr, len)` pair into a mutable byte slice, returning
/// `Some(&mut [])` without dereferencing `ptr` when `len == 0` and `None` on
/// negative length or null pointer with positive length.
unsafe fn raw_slice_mut<'a>(ptr: *mut u8, len: c_int) -> Option<&'a mut [u8]> {
    let len = usize::try_from(len).ok()?;
    if len == 0 {
        return Some(&mut []);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: caller guarantees `ptr` is valid for writes of `len` bytes and
    // uniquely borrowed for `'a`.
    Some(unsafe { slice::from_raw_parts_mut(ptr, len) })
}

unsafe extern "C" fn provider_get_name(_ctx: *mut c_void) -> *const c_char {
    PROVIDER_NAME.as_ptr()
}

unsafe extern "C" fn provider_get_version(_ctx: *mut c_void) -> *const c_char {
    PROVIDER_VERSION.as_ptr()
}

unsafe extern "C" fn provider_get_cipher(_ctx: *mut c_void) -> *const c_char {
    CIPHER_NAME.as_ptr()
}

unsafe extern "C" fn provider_get_key_sz(_ctx: *mut c_void) -> c_int {
    AES256_KEY_BYTES as c_int
}

unsafe extern "C" fn provider_get_iv_sz(_ctx: *mut c_void) -> c_int {
    AES_IV_BYTES as c_int
}

unsafe extern "C" fn provider_get_block_sz(_ctx: *mut c_void) -> c_int {
    AES_BLOCK_BYTES as c_int
}

unsafe extern "C" fn provider_get_hmac_sz(_ctx: *mut c_void, algorithm: c_int) -> c_int {
    match algorithm {
        SQLCIPHER_HMAC_SHA1 => SHA1_DIGEST_BYTES as c_int,
        SQLCIPHER_HMAC_SHA256 => SHA256_DIGEST_BYTES as c_int,
        SQLCIPHER_HMAC_SHA512 => SHA512_DIGEST_BYTES as c_int,
        _ => 0,
    }
}

unsafe extern "C" fn provider_fips_status(_ctx: *mut c_void) -> c_int {
    0
}

unsafe extern "C" fn provider_ctx_init(ctx: *mut *mut c_void) -> c_int {
    if ctx.is_null() {
        return SQLITE_ERROR;
    }
    // SAFETY: `ctx` is non-null and writable per SQLCipher provider contract.
    unsafe {
        *ctx = ptr::null_mut();
    }
    SQLITE_OK
}

unsafe extern "C" fn provider_ctx_free(ctx: *mut *mut c_void) -> c_int {
    if !ctx.is_null() {
        // SAFETY: `ctx` is non-null and writable per SQLCipher provider contract.
        unsafe {
            *ctx = ptr::null_mut();
        }
    }
    SQLITE_OK
}

unsafe extern "C" fn provider_add_random(
    _ctx: *mut c_void,
    _buffer: *const c_void,
    length: c_int,
) -> c_int {
    if length < 0 {
        return SQLITE_ERROR;
    }
    // OS CSPRNG (`getrandom`) does not accept userspace entropy seeding; match
    // SQLCipher's CommonCrypto provider (`sqlcipher_cc_add_random`).
    SQLITE_OK
}

unsafe extern "C" fn provider_random(
    _ctx: *mut c_void,
    buffer: *mut c_void,
    length: c_int,
) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: SQLCipher provides a writable `buffer` of `length` bytes.
        let Some(out) = (unsafe { raw_slice_mut(buffer.cast::<u8>(), length) }) else {
            return SQLITE_ERROR;
        };
        if out.is_empty() {
            return SQLITE_OK;
        }
        if getrandom::fill(out).is_ok() {
            SQLITE_OK
        } else {
            SQLITE_ERROR
        }
    }));
    result.unwrap_or(SQLITE_ERROR)
}

unsafe extern "C" fn provider_hmac(
    _ctx: *mut c_void,
    algorithm: c_int,
    hmac_key: *const u8,
    key_sz: c_int,
    in_ptr: *const u8,
    in_sz: c_int,
    in2_ptr: *const u8,
    in2_sz: c_int,
    out: *mut u8,
) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if in_ptr.is_null() || out.is_null() {
            return SQLITE_ERROR;
        }
        // SAFETY: pointers and lengths validated by `raw_slice`.
        let Some(key) = (unsafe { raw_slice(hmac_key, key_sz) }) else {
            return SQLITE_ERROR;
        };
        // SAFETY: `in_ptr` is non-null; length validated by `raw_slice`.
        let Some(first) = (unsafe { raw_slice(in_ptr, in_sz) }) else {
            return SQLITE_ERROR;
        };
        let second = if in2_ptr.is_null() {
            if in2_sz < 0 {
                return SQLITE_ERROR;
            }
            &[][..]
        } else {
            // SAFETY: `in2_ptr` is non-null; length validated by `raw_slice`.
            let Some(slice) = (unsafe { raw_slice(in2_ptr, in2_sz) }) else {
                return SQLITE_ERROR;
            };
            slice
        };

        match algorithm {
            SQLCIPHER_HMAC_SHA1 => {
                let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(key) else {
                    return SQLITE_ERROR;
                };
                mac.update(first);
                if !second.is_empty() {
                    mac.update(second);
                }
                let tag = Zeroizing::new(mac.finalize().into_bytes());
                // SAFETY: SQLCipher allocates at least `get_hmac_sz(SHA1) == 20` bytes at `out`.
                unsafe {
                    ptr::copy_nonoverlapping(tag.as_ptr(), out, SHA1_DIGEST_BYTES);
                }
                SQLITE_OK
            }
            SQLCIPHER_HMAC_SHA256 => {
                let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else {
                    return SQLITE_ERROR;
                };
                mac.update(first);
                if !second.is_empty() {
                    mac.update(second);
                }
                let tag = Zeroizing::new(mac.finalize().into_bytes());
                // SAFETY: SQLCipher allocates at least `get_hmac_sz(SHA256) == 32` bytes at `out`.
                unsafe {
                    ptr::copy_nonoverlapping(tag.as_ptr(), out, SHA256_DIGEST_BYTES);
                }
                SQLITE_OK
            }
            SQLCIPHER_HMAC_SHA512 => {
                let Ok(mut mac) = Hmac::<Sha512>::new_from_slice(key) else {
                    return SQLITE_ERROR;
                };
                mac.update(first);
                if !second.is_empty() {
                    mac.update(second);
                }
                let tag = Zeroizing::new(mac.finalize().into_bytes());
                // SAFETY: SQLCipher allocates at least `get_hmac_sz(SHA512) == 64` bytes at `out`.
                unsafe {
                    ptr::copy_nonoverlapping(tag.as_ptr(), out, SHA512_DIGEST_BYTES);
                }
                SQLITE_OK
            }
            _ => SQLITE_ERROR,
        }
    }));
    result.unwrap_or(SQLITE_ERROR)
}

unsafe extern "C" fn provider_kdf(
    _ctx: *mut c_void,
    algorithm: c_int,
    pass: *const u8,
    pass_sz: c_int,
    salt: *const u8,
    salt_sz: c_int,
    workfactor: c_int,
    key_sz: c_int,
    key: *mut u8,
) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Ok(rounds) = u32::try_from(workfactor) else {
            return SQLITE_ERROR;
        };
        if rounds == 0 {
            return SQLITE_ERROR;
        }
        // SAFETY: pointers and lengths validated by `raw_slice` / `raw_slice_mut`.
        let Some(pass_bytes) = (unsafe { raw_slice(pass, pass_sz) }) else {
            return SQLITE_ERROR;
        };
        // SAFETY: pointers and lengths validated by `raw_slice`.
        let Some(salt_bytes) = (unsafe { raw_slice(salt, salt_sz) }) else {
            return SQLITE_ERROR;
        };
        // SAFETY: `key` is owned output buffer of `key_sz` bytes.
        let Some(out_key) = (unsafe { raw_slice_mut(key, key_sz) }) else {
            return SQLITE_ERROR;
        };
        if out_key.is_empty() {
            return SQLITE_OK;
        }
        match algorithm {
            SQLCIPHER_PBKDF2_HMAC_SHA1 => {
                pbkdf2_hmac::<Sha1>(pass_bytes, salt_bytes, rounds, out_key);
                SQLITE_OK
            }
            SQLCIPHER_PBKDF2_HMAC_SHA256 => {
                pbkdf2_hmac::<Sha256>(pass_bytes, salt_bytes, rounds, out_key);
                SQLITE_OK
            }
            SQLCIPHER_PBKDF2_HMAC_SHA512 => {
                pbkdf2_hmac::<Sha512>(pass_bytes, salt_bytes, rounds, out_key);
                SQLITE_OK
            }
            _ => SQLITE_ERROR,
        }
    }));
    result.unwrap_or(SQLITE_ERROR)
}

unsafe extern "C" fn provider_cipher(
    _ctx: *mut c_void,
    mode: c_int,
    key: *const u8,
    key_sz: c_int,
    iv: *const u8,
    in_ptr: *const u8,
    in_sz: c_int,
    out: *mut u8,
) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if key_sz != AES256_KEY_BYTES as c_int || key.is_null() || iv.is_null() {
            return SQLITE_ERROR;
        }
        let Ok(len) = usize::try_from(in_sz) else {
            return SQLITE_ERROR;
        };
        if !len.is_multiple_of(AES_BLOCK_BYTES) {
            return SQLITE_ERROR;
        }
        if len == 0 {
            return match mode {
                SQLCIPHER_DECRYPT | SQLCIPHER_ENCRYPT => SQLITE_OK,
                _ => SQLITE_ERROR,
            };
        }
        if in_ptr.is_null() || out.is_null() {
            return SQLITE_ERROR;
        }

        // Copy `key` and `iv` onto the stack (zeroized on drop) before
        // borrowing `out` mutably, and copy `in_ptr -> out` with `ptr::copy`
        // (memmove semantics) so overlapping or in-place (`in_ptr == out`)
        // calls never create aliasing `&[u8]` / `&mut [u8]` references.
        let mut key_buf = Zeroizing::new([0u8; AES256_KEY_BYTES]);
        let mut iv_buf = Zeroizing::new([0u8; AES_IV_BYTES]);
        // SAFETY: `key` is non-null with `key_sz == 32`; `iv` is non-null with
        // SQLCipher's fixed 16-byte AES-CBC IV.
        unsafe {
            ptr::copy_nonoverlapping(key, key_buf.as_mut_ptr(), AES256_KEY_BYTES);
            ptr::copy_nonoverlapping(iv, iv_buf.as_mut_ptr(), AES_IV_BYTES);
            ptr::copy(in_ptr, out, len);
        }

        // SAFETY: `out` is non-null, valid for `len` bytes, and no longer
        // aliased through `in_ptr`.
        let out_slice = unsafe { slice::from_raw_parts_mut(out, len) };
        let (blocks, tail) = InOutBuf::from(out_slice).into_chunks::<U16>();
        if !tail.is_empty() {
            return SQLITE_ERROR;
        }

        match mode {
            SQLCIPHER_ENCRYPT => {
                let mut enc = cbc::Encryptor::<Aes256>::new((&*key_buf).into(), (&*iv_buf).into());
                enc.encrypt_blocks_inout(blocks);
                SQLITE_OK
            }
            SQLCIPHER_DECRYPT => {
                let mut dec = cbc::Decryptor::<Aes256>::new((&*key_buf).into(), (&*iv_buf).into());
                dec.decrypt_blocks_inout(blocks);
                SQLITE_OK
            }
            _ => SQLITE_ERROR,
        }
    }));
    result.unwrap_or(SQLITE_ERROR)
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    use zeroize::ZeroizeOnDrop;

    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn crypto_primitives_implement_zeroize_on_drop() {
        assert_zeroize_on_drop::<Aes256>();
        assert_zeroize_on_drop::<cbc::Encryptor<Aes256>>();
        assert_zeroize_on_drop::<cbc::Decryptor<Aes256>>();
        assert_zeroize_on_drop::<Sha1>();
        assert_zeroize_on_drop::<Sha256>();
        assert_zeroize_on_drop::<Sha512>();
        assert_zeroize_on_drop::<<Sha1 as hmac::EagerHash>::Core>();
        assert_zeroize_on_drop::<<Sha256 as hmac::EagerHash>::Core>();
        assert_zeroize_on_drop::<<Sha512 as hmac::EagerHash>::Core>();
        assert_zeroize_on_drop::<
            hmac::digest::block_buffer::BlockBuffer<
                hmac::digest::consts::U64,
                hmac::digest::block_buffer::Eager,
            >,
        >();
    }

    fn setup_test_provider() -> SqlCipherProvider {
        let mut p = SqlCipherProvider {
            init: None,
            shutdown: None,
            get_provider_name: None,
            add_random: None,
            random: None,
            hmac: None,
            kdf: None,
            cipher: None,
            get_cipher: None,
            get_key_sz: None,
            get_iv_sz: None,
            get_block_sz: None,
            get_hmac_sz: None,
            ctx_init: None,
            ctx_free: None,
            fips_status: None,
            get_provider_version: None,
            next: ptr::null_mut(),
        };
        assert_eq!(unsafe { mdk_sqlcipher_provider_setup(&mut p) }, SQLITE_OK);
        p
    }

    /// NIST SP 800-38A F.2.5 / F.2.6 AES-256-CBC encrypt & decrypt KATs,
    /// covering both separate buffers and in-place aliasing (`in == out`).
    #[test]
    fn aes256_cbc_matches_nist_sp800_38a_kat_and_in_place_aliasing() {
        let p = setup_test_provider();
        let cipher = p.cipher.unwrap();

        let key = hex::decode("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
            .unwrap();
        let iv = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let plaintext = hex::decode(
            "6bc1bee22e409f96e93d7e117393172a\
             ae2d8a571e03ac9c9eb76fac45af8e51\
             30c81c46a35ce411e5fbc1191a0a52ef\
             f69f2445df4f9b17ad2b417be66c3710",
        )
        .unwrap();
        let expected_ct = hex::decode(
            "f58c4c04d6e5f1ba779eabfb5f7bfbd6\
             9cfc4e967edb808d679f777bc6702c7d\
             39f23369a9d9bacfa530e26304231461\
             b2eb05e2c39be9fcda6c19078c6a9d1b",
        )
        .unwrap();

        // Separate input/output buffers
        let mut ct = vec![0u8; plaintext.len()];
        assert_eq!(
            unsafe {
                cipher(
                    ptr::null_mut(),
                    SQLCIPHER_ENCRYPT,
                    key.as_ptr(),
                    key.len() as c_int,
                    iv.as_ptr(),
                    plaintext.as_ptr(),
                    plaintext.len() as c_int,
                    ct.as_mut_ptr(),
                )
            },
            SQLITE_OK
        );
        assert_eq!(ct, expected_ct);

        let mut pt = vec![0u8; ct.len()];
        assert_eq!(
            unsafe {
                cipher(
                    ptr::null_mut(),
                    SQLCIPHER_DECRYPT,
                    key.as_ptr(),
                    key.len() as c_int,
                    iv.as_ptr(),
                    ct.as_ptr(),
                    ct.len() as c_int,
                    pt.as_mut_ptr(),
                )
            },
            SQLITE_OK
        );
        assert_eq!(pt, plaintext);

        // In-place aliasing (`in == out`)
        let mut inplace = plaintext.clone();
        assert_eq!(
            unsafe {
                cipher(
                    ptr::null_mut(),
                    SQLCIPHER_ENCRYPT,
                    key.as_ptr(),
                    key.len() as c_int,
                    iv.as_ptr(),
                    inplace.as_ptr(),
                    inplace.len() as c_int,
                    inplace.as_mut_ptr(),
                )
            },
            SQLITE_OK
        );
        assert_eq!(inplace, expected_ct);
        assert_eq!(
            unsafe {
                cipher(
                    ptr::null_mut(),
                    SQLCIPHER_DECRYPT,
                    key.as_ptr(),
                    key.len() as c_int,
                    iv.as_ptr(),
                    inplace.as_ptr(),
                    inplace.len() as c_int,
                    inplace.as_mut_ptr(),
                )
            },
            SQLITE_OK
        );
        assert_eq!(inplace, plaintext);
    }

    /// RFC 2202 (HMAC-SHA1) and RFC 4231 (HMAC-SHA256, HMAC-SHA512) Test Case 1,
    /// exercising both single-buffer (`in2 = NULL`) and two-buffer (`in + in2`)
    /// invocations matching SQLCipher's `page || pgno` MAC layout.
    #[test]
    fn hmac_matches_rfc2202_and_rfc4231_kats_single_and_split_buffers() {
        let p = setup_test_provider();
        let hmac_fn = p.hmac.unwrap();
        let key = [0x0bu8; 20];
        let msg = b"Hi There";
        let cases: &[(c_int, usize, &str)] = &[
            (
                SQLCIPHER_HMAC_SHA1,
                SHA1_DIGEST_BYTES,
                "b617318655057264e28bc0b6fb378c8ef146be00",
            ),
            (
                SQLCIPHER_HMAC_SHA256,
                SHA256_DIGEST_BYTES,
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                SQLCIPHER_HMAC_SHA512,
                SHA512_DIGEST_BYTES,
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ),
        ];

        for &(alg, digest_len, expected_hex) in cases {
            // Single-buffer (`in2 == NULL`)
            let mut out = vec![0u8; digest_len];
            assert_eq!(
                unsafe {
                    hmac_fn(
                        ptr::null_mut(),
                        alg,
                        key.as_ptr(),
                        key.len() as c_int,
                        msg.as_ptr(),
                        msg.len() as c_int,
                        ptr::null(),
                        0,
                        out.as_mut_ptr(),
                    )
                },
                SQLITE_OK
            );
            assert_eq!(hex::encode(&out), expected_hex);

            // Split two-buffer (`"Hi "` + `"There"`)
            let mut out_split = vec![0u8; digest_len];
            assert_eq!(
                unsafe {
                    hmac_fn(
                        ptr::null_mut(),
                        alg,
                        key.as_ptr(),
                        key.len() as c_int,
                        msg[..3].as_ptr(),
                        3,
                        msg[3..].as_ptr(),
                        (msg.len() - 3) as c_int,
                        out_split.as_mut_ptr(),
                    )
                },
                SQLITE_OK
            );
            assert_eq!(hex::encode(&out_split), expected_hex);
        }
    }

    /// RFC 6070 PBKDF2-HMAC-SHA1 and PBKDF2-HMAC-SHA256 / SHA512 KATs
    /// (`password = "password"`, `salt = "salt"`, `c = 4096`, `dkLen = 32`).
    #[test]
    fn kdf_matches_pbkdf2_sha1_sha256_sha512_kats() {
        let p = setup_test_provider();
        let kdf_fn = p.kdf.unwrap();
        let pass = b"password";
        let salt = b"salt";
        let cases: &[(c_int, &str)] = &[
            (
                SQLCIPHER_PBKDF2_HMAC_SHA1,
                "4b007901b765489abead49d926f721d065a429c12e463f6c4cd79401085b03db",
            ),
            (
                SQLCIPHER_PBKDF2_HMAC_SHA256,
                "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
            ),
            (
                SQLCIPHER_PBKDF2_HMAC_SHA512,
                "d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5",
            ),
        ];

        for &(alg, expected_hex) in cases {
            let mut out = [0u8; 32];
            assert_eq!(
                unsafe {
                    kdf_fn(
                        ptr::null_mut(),
                        alg,
                        pass.as_ptr(),
                        pass.len() as c_int,
                        salt.as_ptr(),
                        salt.len() as c_int,
                        4096,
                        out.len() as c_int,
                        out.as_mut_ptr(),
                    )
                },
                SQLITE_OK
            );
            assert_eq!(hex::encode(out), expected_hex);
        }
    }

    #[test]
    fn provider_callbacks_reject_invalid_arguments_and_report_metadata() {
        assert_eq!(
            unsafe { mdk_sqlcipher_provider_setup(ptr::null_mut()) },
            SQLITE_ERROR
        );

        let p = setup_test_provider();
        assert_eq!(
            unsafe { CStr::from_ptr((p.get_provider_name.unwrap())(ptr::null_mut())) },
            PROVIDER_NAME
        );
        assert_eq!(
            unsafe { CStr::from_ptr((p.get_provider_version.unwrap())(ptr::null_mut())) },
            PROVIDER_VERSION
        );
        assert_eq!(
            unsafe { CStr::from_ptr((p.get_cipher.unwrap())(ptr::null_mut())) },
            CIPHER_NAME
        );
        assert_eq!(unsafe { (p.get_key_sz.unwrap())(ptr::null_mut()) }, 32);
        assert_eq!(unsafe { (p.get_iv_sz.unwrap())(ptr::null_mut()) }, 16);
        assert_eq!(unsafe { (p.get_block_sz.unwrap())(ptr::null_mut()) }, 16);
        assert_eq!(
            unsafe { (p.get_hmac_sz.unwrap())(ptr::null_mut(), SQLCIPHER_HMAC_SHA1) },
            20
        );
        assert_eq!(
            unsafe { (p.get_hmac_sz.unwrap())(ptr::null_mut(), SQLCIPHER_HMAC_SHA256) },
            32
        );
        assert_eq!(
            unsafe { (p.get_hmac_sz.unwrap())(ptr::null_mut(), SQLCIPHER_HMAC_SHA512) },
            64
        );
        assert_eq!(unsafe { (p.get_hmac_sz.unwrap())(ptr::null_mut(), 99) }, 0);
        assert_eq!(unsafe { (p.fips_status.unwrap())(ptr::null_mut()) }, 0);

        // Random generates distinct non-zero blocks and rejects negative/null args
        let random_fn = p.random.unwrap();
        let mut r1 = [0u8; 32];
        let mut r2 = [0u8; 32];
        assert_eq!(
            unsafe { random_fn(ptr::null_mut(), r1.as_mut_ptr().cast(), 32) },
            SQLITE_OK
        );
        assert_eq!(
            unsafe { random_fn(ptr::null_mut(), r2.as_mut_ptr().cast(), 32) },
            SQLITE_OK
        );
        assert_ne!(r1, [0u8; 32]);
        assert_ne!(r1, r2);
        assert_eq!(
            unsafe { random_fn(ptr::null_mut(), ptr::null_mut(), 16) },
            SQLITE_ERROR
        );
        assert_eq!(
            unsafe { random_fn(ptr::null_mut(), r1.as_mut_ptr().cast(), -1) },
            SQLITE_ERROR
        );

        // Cipher rejects wrong key length, non-block-aligned input, unknown mode
        let cipher = p.cipher.unwrap();
        let key = [0u8; 32];
        let iv = [0u8; 16];
        let mut buf = [0u8; 32];
        assert_eq!(
            unsafe {
                cipher(
                    ptr::null_mut(),
                    SQLCIPHER_ENCRYPT,
                    key.as_ptr(),
                    16,
                    iv.as_ptr(),
                    buf.as_ptr(),
                    16,
                    buf.as_mut_ptr(),
                )
            },
            SQLITE_ERROR
        );
        assert_eq!(
            unsafe {
                cipher(
                    ptr::null_mut(),
                    SQLCIPHER_ENCRYPT,
                    key.as_ptr(),
                    32,
                    iv.as_ptr(),
                    buf.as_ptr(),
                    15,
                    buf.as_mut_ptr(),
                )
            },
            SQLITE_ERROR
        );
        assert_eq!(
            unsafe {
                cipher(
                    ptr::null_mut(),
                    99,
                    key.as_ptr(),
                    32,
                    iv.as_ptr(),
                    buf.as_ptr(),
                    16,
                    buf.as_mut_ptr(),
                )
            },
            SQLITE_ERROR
        );

        // KDF rejects zero/negative rounds and unknown algorithm
        let kdf = p.kdf.unwrap();
        assert_eq!(
            unsafe {
                kdf(
                    ptr::null_mut(),
                    SQLCIPHER_PBKDF2_HMAC_SHA512,
                    key.as_ptr(),
                    8,
                    iv.as_ptr(),
                    16,
                    0,
                    32,
                    buf.as_mut_ptr(),
                )
            },
            SQLITE_ERROR
        );
        assert_eq!(
            unsafe {
                kdf(
                    ptr::null_mut(),
                    99,
                    key.as_ptr(),
                    8,
                    iv.as_ptr(),
                    16,
                    1,
                    32,
                    buf.as_mut_ptr(),
                )
            },
            SQLITE_ERROR
        );
    }
}
