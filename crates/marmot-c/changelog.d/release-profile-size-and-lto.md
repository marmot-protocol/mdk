### Changed

- Packaged `marmot-c` release artifacts now build with `opt-level = "s"` (keeping hot SQLCipher, OpenMLS/HPKE, and crypto crates at `opt-level = 3`), active thin LTO (`--crate-type cdylib,staticlib` without `lib`, removing unused dependency `.llvmbc` bitcode from `libmarmot_c.a`), and `strip = "debuginfo"` on non-Darwin builds while preserving `panic = "unwind"` (`MARMOT_STATUS_PANIC_CAUGHT`).
