### Breaking changes

- Removed the retired 15-second maintenance-tick and watchdog variants (`WorkerMaintenance`, `WatchdogMaintenanceNextDue`, and `WatchdogMissedWake*`) from re-exported `RuntimePerformanceOperation` (`#2923`, `#3265`).

### Fixed

- Removed the account worker's 15-second `maintenance_tick` polling interval and watchdog now that every maintenance job runs on its own event wakes and deadlines, eliminating periodic idle worker wakes and due-time scans (`#2923`, `#3265`).
- Preserved `pause_maintenance` across account worker client reconnects so a paused account stays paused after a transport reopen (`#2923`).
