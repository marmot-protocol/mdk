### Fixed

- Prevent high-rate wakes, commands, or deliveries on higher-priority arms of the account worker's biased `select!` from starving due scheduled jobs (`SessionMaintenance`, `Recovery`, `ContentBackfill`, device-group sync, and MultiDevice sibling adds), by guaranteeing due scheduled jobs a turn after a bounded burst of non-scheduled turns and yielding to the executor after each scheduled turn.
- Suppress `DeviceGroupWakes` broadcasts for untracked non-local KeyPackage publications and duplicate sign-in nudges until the local account's sign-in check consumes the pending nudge.
