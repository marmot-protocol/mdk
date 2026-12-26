### Fixed

- Queue pre-departure push registration removals and their compensating shares in a single SQLite transaction, closing the crash, client-reopen, and transaction-rollback windows left by the previous in-memory hold (`#4994`).
- `delete_group_local` now also drains a pending push share that restores a token retired by this device's own removal before wiping local projection data, while continuing to wipe ordinary pending shares without blocking offline or dead-relay deletes.
