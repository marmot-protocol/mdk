# Vendored `libsqlite3-sys` 0.39.1 patch

This directory is a minimal copy of `libsqlite3-sys` 0.39.1 from upstream
`rusqlite` commit `0f1ab7393ae5d62d44a94a5a5107c00b23d4ed58` (`sqlcipher-src =420.0.0`),
carrying three changes in `build.rs`:

1. Backport of upstream `rusqlite` PR #1995
   (`fe8932f1ea48de3936a1c586aadbfd955c064f6f`, shipped in `rusqlite 0.44.0` /
   `libsqlite3-sys 0.41.0`) skipping OpenSSL / CommonCrypto linking when a
   custom SQLCipher crypto provider is selected.
2. Defaulting `bundled-sqlcipher` (when `bundled-sqlcipher-vendored-openssl` is
   not enabled and `LIBSQLITE3_FLAGS` does not explicitly name a
   `-DSQLCIPHER_CRYPTO_*` backend) to
   `-DSQLCIPHER_CRYPTO_CUSTOM=mdk_sqlcipher_provider_setup`, so `cargo install
   --git`, custom `LIBSQLITE3_FLAGS` builds, and downstream Rust workspaces
   patching `libsqlite3-sys` from MDK automatically link `sqlcipher-crypto`
   without silently falling back to OpenSSL or CommonCrypto.
3. Setting `SQLITE_DEFAULT_MEMSTATUS=0` for bundled SQLCipher. That default
   applies to the workspace, `cargo install --git`, and downstream builds using
   the vendored patch.

The pre-generated system-SQLite bindings (`bindgen-bindings/`) are kept so
other crates in a patched downstream workspace can still link system SQLite.
The 9.2 MiB plain-SQLite C amalgamation (`sqlite3/sqlite3.c`) is intentionally
omitted (plain non-SQLCipher `bundled` SQLite is not supported by this patch);
SQLCipher's C source comes from the crates.io `sqlcipher-src` crate as before.
Any binary in a patched workspace that enables `bundled-sqlcipher` directly
without `storage-sqlite` must also link `sqlcipher-crypto` (or pass an explicit
`-DSQLCIPHER_CRYPTO_*` flag in `LIBSQLITE3_FLAGS`).

Re-evaluate removing this directory once `openmls`'s `openmls_sqlite_storage`
advances past `rusqlite 0.41`.
