### Fixed

- Account worker reconnects now preserve `pause_maintenance` across client reopen, keeping maintenance paused until the host calls `resume_maintenance` (`#2923`).
- While maintenance is paused, account open and reconnect defer fresh automatic KeyPackage preparation (strict-cutover replacements without a prepared candidate, generator upgrades, primary refreshes on open, and unprepared secondary suites) until `resume_maintenance`, while keeping already-prepared publication retries enabled without authoring device-group commits (`#2923`).
