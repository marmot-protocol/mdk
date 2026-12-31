### Changed

- Packaged MarmotKit artifacts now build with `opt-level = "s"` (keeping hot SQLCipher, OpenMLS/HPKE, and crypto crates at `opt-level = 3`), active thin LTO (`--crate-type cdylib` for Android/host and `--crate-type staticlib` for Apple without `-C embed-bitcode=no`), `panic = "abort"`, and `-Wl,--icf=safe` on Android JNI links, substantially reducing shipped binary size.
- With `panic = "abort"`, any Rust panic in packaged MarmotKit builds terminates the host process instead of unwinding into a UniFFI exception; unexpected host exceptions from `SecretStore` or `ExternalAccountSignerFfi` callbacks now map to `MarmotKitError::Runtime` instead of panicking, and default unwind tables (`.eh_frame` / `.ARM.exidx`) remain enabled for crash symbolication.
