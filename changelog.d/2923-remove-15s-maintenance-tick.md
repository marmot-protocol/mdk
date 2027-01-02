### Breaking changes

- Removed the 19 retired periodic-tick and missed-wake watchdog variants from `marmot_observability::RuntimePerformanceOperation` (re-exported by `marmot_app`): `WorkerMaintenance`, `WatchdogMaintenanceNextDue`, and all 17 `WatchdogMissedWake*` variants (mdk#2923, mdk#3265).

### Changed

- Removed the 15-second `maintenance_tick` interval and missed-wake watchdog from `marmot_app`'s account worker; all scheduled maintenance jobs now run strictly on their own event wakes, post-commit storage-work observers, and durable deadlines (with overdue wall deadlines after system suspend rechecked on host wakes or within `LONGEST_WALL_SLEEP`, 15 minutes). Settled online accounts take zero periodic 15-second worker turns; offline or relayless accounts keep the 15-second recovery retry while the transport is inactive (mdk#2923, mdk#3265).
