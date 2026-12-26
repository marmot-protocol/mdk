### Fixed

- Queue pre-departure push registration removals and their compensating shares in a single SQLite transaction, closing the crash, client-reopen, and transaction-rollback windows left by the previous in-memory hold (`#4994`).
