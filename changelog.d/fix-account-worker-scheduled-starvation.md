### Fixed

- Prevent high-rate wakes, commands, or deliveries on higher-priority arms of the account worker's biased `select!` from starving due scheduled jobs (`SessionMaintenance`, `Recovery`, `ContentBackfill`, device-group sync, and MultiDevice sibling adds), by completing `sleep_until_scheduled` immediately when scheduled work is already due and guaranteeing a fair scheduled turn after a bounded burst of non-scheduled turns.
- Suppress `DeviceGroupWakes` broadcasts for untracked non-local KeyPackage publications and duplicate sign-in nudges until the local account's sign-in check consumes the pending nudge.
