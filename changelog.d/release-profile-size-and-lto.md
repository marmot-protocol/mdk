### Changed

- Release builds now optimize for binary size (`opt-level = "s"`) with active single-CGU thin LTO (`--crate-type` without `lib`) while keeping hot SQLCipher, OpenMLS/HPKE, and cryptographic crates at `opt-level = 3`.
- MarmotKit release artifacts (`marmot-uniffi`) now build with `panic = "abort"` (retaining `.eh_frame` unwind tables for crash symbolication against dSYMs / unstripped symbols) and enable `-Wl,--icf=safe` on Android JNI links; `marmot-c` remains on `panic = "unwind"` to preserve `MARMOT_STATUS_PANIC_CAUGHT` and strips residual DWARF debug info on non-Darwin shared libraries.
