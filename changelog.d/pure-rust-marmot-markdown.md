### Changed

- Replaced the Odin-backed `marmot-markdown` parser and `unsafe` FFI bridge with a pure-Rust (`#![forbid(unsafe_code)]`) implementation with full AST and behavioral parity, removing the Odin compiler build prerequisite from workspace, container, and CI builds.
- Added `marmot_markdown::for_each_inline_nostr_entity` so `marmot-app` extracts NIP-27 `p`-tag mentions without allocating a full Markdown AST.
