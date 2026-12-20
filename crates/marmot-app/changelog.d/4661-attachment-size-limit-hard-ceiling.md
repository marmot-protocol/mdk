### Changed

- Existing persisted explicit or 900 MiB hard-ceiling size-blocked attachment rows now project as `AttachmentTransferState::Failed` with `policy_block_reason: None` instead of `PolicyBlocked(SizeLimit)` (with no dedicated size failure reason on `Failed`), and exhausted automatic-history size-capped or untrusted-host rows now project as `AttachmentTransferState::RetryExhausted` (`policy_block_reason: None`) instead of `PolicyBlocked(SizeLimit)` or `PolicyBlocked(UntrustedHost)` (`#4661`).

### Fixed

- Project explicit and 900 MiB hard-ceiling attachment size failures as `AttachmentTransferState::Failed` (`policy_block_reason: None`) instead of `PolicyBlocked(SizeLimit)`, allow `MarmotAppRuntime::request_explicit_attachment` to promote automatic size-cap refusals while keeping hard-ceiling failures terminal until deliberate `Retry`, preserve automatic `SizeLimit` classification when a sibling locator returns missing (`404`/`410`), and report the enforced transfer limit (rather than untrusted `Content-Length`) on file-download size-limit failures (`#4661`).
