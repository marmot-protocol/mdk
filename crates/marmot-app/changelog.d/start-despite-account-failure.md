### Fixed

- When an account cannot start, `MarmotAppRuntime::start` still starts what belongs to the whole runtime before it
  returns that account's error: relay telemetry, usage diagnostics, the clean-up of old audit files and the first
  directory sync.
