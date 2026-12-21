### Changed

- Existing persisted explicit or 900 MiB hard-ceiling size-blocked attachment rows now project as `AttachmentTransferStateFfi::Failed` with `policy_block_reason: None` instead of `PolicyBlocked(SizeLimit)` (with no dedicated size failure reason on `Failed`), and exhausted automatic-history size-capped or untrusted-host rows now project as `AttachmentTransferStateFfi::RetryExhausted` (`policy_block_reason: None`) instead of `PolicyBlocked(SizeLimit)` or `PolicyBlocked(UntrustedHost)` (`#4661`).

### Fixed

- Distinguish automatic size-cap refusals (`AttachmentTransferStateFfi::PolicyBlocked` with `PolicyBlockReasonFfi::SizeLimit`, promotable via `request_explicit_attachment`) from explicit or 900 MiB hard-ceiling size failures (`AttachmentTransferStateFfi::Failed` with `policy_block_reason: None`, preserved across reopen and not restarted by `request_explicit_attachment`) (`#4661`).
