### Changed

- Existing persisted explicit or 900 MiB hard-ceiling size-blocked attachment rows now project as `MARMOT_ATTACHMENT_TRANSFER_STATE_FAILED` with `has_policy_block_reason = false` instead of `MARMOT_ATTACHMENT_TRANSFER_STATE_POLICY_BLOCKED` (`MARMOT_POLICY_BLOCK_REASON_SIZE_LIMIT`), and exhausted automatic-history size-capped or untrusted-host rows now project as `MARMOT_ATTACHMENT_TRANSFER_STATE_RETRY_EXHAUSTED` (`has_policy_block_reason = false`) instead of `MARMOT_ATTACHMENT_TRANSFER_STATE_POLICY_BLOCKED` (`MARMOT_POLICY_BLOCK_REASON_SIZE_LIMIT` or `MARMOT_POLICY_BLOCK_REASON_UNTRUSTED_HOST`) (`#4661`).

### Fixed

- Distinguish automatic size-cap refusals (`MARMOT_ATTACHMENT_TRANSFER_STATE_POLICY_BLOCKED` with `MARMOT_POLICY_BLOCK_REASON_SIZE_LIMIT`, promotable via `marmot_request_explicit_attachment`) from explicit or 900 MiB hard-ceiling size failures (`MARMOT_ATTACHMENT_TRANSFER_STATE_FAILED` with `has_policy_block_reason = false`, preserved across reopen and not restarted by `marmot_request_explicit_attachment`) (`#4661`).
