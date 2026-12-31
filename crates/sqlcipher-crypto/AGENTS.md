# AGENTS.md - sqlcipher-crypto

Custom SQLCipher C-ABI cryptographic provider (`mdk_sqlcipher_provider_setup`). Human overview:
[`README.md`](README.md).

## Layout

- `src/lib.rs` — `SqlCipherProvider` (`#[repr(C)]` layout matching SQLCipher 4.20.0 `struct sqlcipher_provider`, 18
  pointer-sized fields), `mdk_sqlcipher_provider_setup`, `ensure_linked`, C-ABI callbacks (`aes-256-cbc`,
  `HMAC-SHA1/256/512`, `PBKDF2-HMAC-SHA1/256/512`, `getrandom`), and NIST/RFC KAT unit tests.

## Rules

- Keep `struct SqlCipherProvider` field order and signatures identical to the vendored `sqlcipher.c`
  `struct sqlcipher_provider` definition whenever `libsqlite3-sys` / `sqlcipher-src` updates.
- Never allow a Rust panic to unwind across an `extern "C"` callback boundary.
- Validate every pointer and `c_int` length before forming slices, and handle in-place buffer aliasing (`in == out`)
  in `provider_cipher` without aliasing `&[u8]` and `&mut [u8]`.
- Keep this crate a zero-internal-dep leaf compiled at `opt-level = 3` in `[profile.dev]` so generic RustCrypto loops
  stay fast in dev/test builds. End-to-end live SQLCipher and OpenSSL fixture tests stay in
  `crates/storage-sqlite/src/base/sqlcipher_provider_tests.rs`.

## Verification

```sh
cargo test -p sqlcipher-crypto
cargo clippy -p sqlcipher-crypto --all-targets -- -D warnings
```
