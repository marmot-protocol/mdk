### Changed

- `marmot_begin_recovery_words` now returns 24 BIP-39 words (Recovery Key v2) and `marmot_begin_backup_restore` accepts both 24-word v2 and legacy 12-word v1 phrases, with `recovery_public_key_hex` returning variable-length hex (`2,446` chars for v2, `64` chars for legacy v1) and no C ABI break (`#3975`).
