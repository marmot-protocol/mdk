### Changed

- Packaged MarmotKit artifacts now build with `opt-level = "s"` (keeping hot SQLCipher, OpenMLS/HPKE, and crypto crates at `opt-level = 3`), active thin LTO (`--crate-type cdylib` for Android/host and `--crate-type staticlib` for Apple without `-C embed-bitcode=no`), `panic = "abort"` (with `.eh_frame` retained for crash symbolication), and `-Wl,--icf=safe` on Android JNI links, substantially reducing shipped binary size.
