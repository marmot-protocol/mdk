### Changed

- Existing persisted explicit or 900 MiB hard-ceiling size-blocked attachment rows (`explicit_request = 1` or `size_blocked_max >= MAX_RETAINED_FILE_ATTACHMENT_BYTES`) now project as `AttachmentTransferState::Failed` with `policy_block_reason: None` instead of `PolicyBlocked(SizeLimit)` (with no dedicated size failure reason on `Failed`), and exhausted automatic-history size-capped or untrusted-host rows now project as `AttachmentTransferState::RetryExhausted` (`policy_block_reason: None`) instead of `PolicyBlocked(SizeLimit)` or `PolicyBlocked(UntrustedHost)` (`#4661`).

### Fixed

- Distinguish automatic attachment size-cap policy blocks (`explicit_request = 0`, `state = 4`, remaining retry budget, and `0 <= size_blocked_max < MAX_RETAINED_FILE_ATTACHMENT_BYTES`, projected as `AttachmentTransferState::PolicyBlocked` with `PolicyBlockReason::SizeLimit`) from explicit or hard-ceiling size failures (`Failed` with `policy_block_reason: None`), allow `promote_attachment_demand` / `request_explicit_attachment` to promote automatic size-cap blocks while refusing hard-ceiling failures, requeue claimed automatic attempts whose `transfer_limit` was raised mid-flight, and prevent automatic transfer-cap increases from readmitting explicit, hard-ceiling, completed, storage-blocked, or exhausted rows (`#4661`).
