### Fixed

- Prevent an attempt in flight when the account switches to `MARMOT_AUTO_FETCH_HOST_POLICY_ALLOW_SENDER_LOCATORS` from stranding in `MARMOT_ATTACHMENT_TRANSFER_STATE_POLICY_BLOCKED` (`MARMOT_POLICY_BLOCK_REASON_UNTRUSTED_HOST`) or losing its fourth automatic-history claim refund into `MARMOT_ATTACHMENT_TRANSFER_STATE_RETRY_EXHAUSTED`, skip exhausted automatic-history rows when resuming untrusted-host blocks, and heal pre-upgrade stranded rows at each worker start for accounts already allowing sender locators (`#4714`).
