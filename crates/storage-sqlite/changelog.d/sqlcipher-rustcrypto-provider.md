### Breaking changes

- Switched `rusqlite` from `bundled-sqlcipher-vendored-openssl` to `bundled-sqlcipher` backed by the new `sqlcipher-crypto` RustCrypto provider (`mdk_sqlcipher_provider_setup`). Downstream Rust Git-dependency consumers must replace the `0.22.0` `rusqlite` `libsqlite3-sys` `[patch.crates-io]` entry in their root `Cargo.toml` with `libsqlite3-sys = { git = "https://github.com/marmot-protocol/mdk.git", rev = "<mdk-commit-or-tag>" }` to avoid linking system OpenSSL.

### Changed

- Replaced vendored OpenSSL with the pure-Rust `sqlcipher-crypto` provider (`aes`, `cbc`, `hmac`, `pbkdf2`, `sha1`, `sha2`, `getrandom`) with full byte-for-byte SQLCipher 3 and SQLCipher 4 on-disk compatibility.
