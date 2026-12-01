### Breaking changes

- `EpochId::next` now returns `Option<EpochId>` using checked arithmetic instead of wrapping on `u64::MAX`.
- `encode_quic_varint` now returns `Result<(), String>` and rejects values above `MAX_QUIC_VARINT` (`(1 << 62) - 1`) without mutating the output buffer.

### Fixed

- `reject_unsafe_group_avatar_contact_url` now rejects non-`https` URL schemes before checking the target host.
