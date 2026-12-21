### Added

- Added `AccountDeviceRuntime::key_package_maintenance_catch_up_plan` to evaluate KeyPackage catch-up readiness and its earliest actionable deadline from a single wall-clock sample and lifecycle snapshot (`#3265`).

### Fixed

- Included `current_not_after` and secondary-suite advertisement dwell deadlines in `AccountDeviceRuntime::key_package_maintenance_next_due`, and excluded consumed or pending-replacement suites before taking the minimum so an older suite never masks a future eligible refresh (`#3265`).
