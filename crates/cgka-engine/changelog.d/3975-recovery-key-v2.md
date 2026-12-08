### Breaking changes

- Replaced unversioned `RECOVERY_ENTROPY_LEN`, `derive_recovery_key_pair`, `open_with_recovery_key`, and `Engine::{recovery_public_key, open_with_recovery_key}` in `recovery_key` with explicit v1 (`16`-byte entropy) and v2 (`32`-byte entropy, explicit `RecoveryKeyHpkeSuite`) APIs (`#3975`).

### Added

- Implemented **Recovery Key v2** (`marmot#545`): `MLKEM768-X25519` / `HKDF-SHA384` / `ChaCha20Poly1305` (`0x647a` / `0x0002` / `0x0003`) via `hpke-rs` + `hpke-rs-rust-crypto/experimental` decoupled from MLS `supported_ciphersuites = [0x0001]` (`#3973`), tagged `0x02 || ...` encoding/decoding (`parse_recovery_public_key`, `recovery_key_version`, `encode_recovery_v2_public_key`), and version-aware `seal_to_recovery_key` / `open_with_recovery_key_v2` alongside legacy v1.
