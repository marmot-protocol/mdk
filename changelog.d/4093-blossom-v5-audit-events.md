### Breaking changes

- `marmot_forensics::AuditEventKind` adds `AttachmentUploadOutcome` and `AttachmentDownloadOutcome` for the new v5
  `attachment_upload_outcome` and `attachment_download_outcome` rows. The enum is not `#[non_exhaustive]`, so
  exhaustive matches add arms (`#4093`). Downstream `internet-privacy/whitenoise-data` must repin the v5 schema and
  port `src/v5/validation.rs` before clients emitting these rows ship.
- `storage-sqlite`: `SqliteAppStorage::fail_attachment_acquisition` and `SqliteAppStorage::block_attachment_storage`
  now return `StorageResult<AttachmentAcquisitionSettlement>` instead of `StorageResult<bool>` (call `.applied()` for
  the previous boolean check), and `SqliteAppStorage::block_attachment_size_policy`,
  `SqliteAppStorage::block_attachment_untrusted_host`, and
  `SqliteAppStorage::block_attachment_untrusted_host_with_wait` now return
  `StorageResult<AttachmentAcquisitionSettlement>` instead of `StorageResult<()>` (`#4093`).
- `storage-sqlite`: `SqliteAppStorage::finish_attachment_preparation` and
  `SqliteAppStorage::park_attachment_permission` now return `StorageResult<bool>` instead of `StorageResult<()>`
  (`#4093`).
- `storage-sqlite`: `AttachmentAcquisition` gains `pub claimed_attempt: u64` (Rust code constructing or exhaustively
  matching its fields must account for the new field), and `AttachmentAcquisitionSettlement` is newly exported from
  `storage-sqlite` (`#4093`).
