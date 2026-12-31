# sqlcipher-crypto

Custom SQLCipher cryptographic provider (`mdk_sqlcipher_provider_setup`) backed by RustCrypto (`aes`, `cbc`, `hmac`,
`pbkdf2`, `sha1`, `sha2`) and OS randomness (`getrandom`).

SQLCipher selects this provider by default through
[`vendor/libsqlite3-sys`](../../vendor/libsqlite3-sys/README.md)
(`-DSQLCIPHER_CRYPTO_CUSTOM=mdk_sqlcipher_provider_setup`), removing vendored
OpenSSL from MDK binaries while preserving byte-for-byte on-disk compatibility
with SQLCipher 3 and SQLCipher 4 databases.

Keeping the provider in its own leaf crate allows `[profile.dev]` to compile it at `opt-level = 3` alongside
`libsqlite3-sys` without slowing incremental rebuilds of `storage-sqlite`.

## Run the tests

```sh
cargo test -p sqlcipher-crypto
```

Agent-facing scope and invariants: [`AGENTS.md`](AGENTS.md).
