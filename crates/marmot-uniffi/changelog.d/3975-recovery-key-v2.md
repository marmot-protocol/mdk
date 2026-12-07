### Changed

- `begin_recovery_words` now returns 24 BIP-39 words (`RecoveryKeyVersion::V2`, `MLKEM768-X25519` / `HKDF-SHA384` / `ChaCha20Poly1305`), `begin_backup_restore` accepts both 24-word v2 and legacy 12-word v1 phrases, and `recovery_public_key_hex` carries variable-length hex (`2,446` chars for v2 `tagged_pk`, `64` chars for legacy v1) (`#3975`).
