### Fixed

- Prevent an attempt in flight when the account switches to `AllowSenderLocators` from stranding in `PolicyBlocked(UntrustedHost)` or losing its fourth automatic-history claim refund into `RetryExhausted`, skip exhausted automatic-history rows when resuming `UntrustedHost` blocks, and heal pre-upgrade stranded `UntrustedHost` rows at each worker start for accounts already using `AllowSenderLocators` (`#4714`).
