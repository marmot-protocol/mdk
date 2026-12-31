### Changed

- Release builds now optimize for binary size (`opt-level = "s"`) with active single-CGU thin LTO (`--crate-type` without `lib`) while keeping hot SQLCipher, OpenMLS/HPKE, and cryptographic crates at `opt-level = 3`.
- Packaged MarmotKit release artifacts (`marmot-uniffi`) now build with `panic = "abort"`, so any Rust panic terminates the host process instead of unwinding across UniFFI; unexpected host callback exceptions from `SecretStore` or `ExternalAccountSignerFfi` are converted into `MarmotKitError::Runtime` rather than panicking, and default unwind tables (`.eh_frame` / `.ARM.exidx`) remain enabled so crash reporters symbolicate aborts against dSYMs or unstripped symbols. Android JNI links also enable `-Wl,--icf=safe`.
- `marmot-c` remains on `panic = "unwind"` to preserve `MARMOT_STATUS_PANIC_CAUGHT` and strips residual DWARF debug info (`strip = "debuginfo"`) on non-Darwin builds.
