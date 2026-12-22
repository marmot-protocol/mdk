### Added

- Added `marmot_session::AccountDeviceRuntime::key_package_maintenance_catch_up_plan` (returning `marmot_session::KeyPackageCatchUpPlan`) to evaluate KeyPackage catch-up readiness, its earliest actionable future deadline, and whether any secondary suite read was incomplete from a single wall-clock sample and lifecycle snapshot (`#3265`).

### Fixed

- Included `current_not_after` and secondary-suite advertisement dwell deadlines in `marmot_session::AccountDeviceRuntime::key_package_maintenance_next_due`, and excluded consumed, slot-only, or pending-replacement suites before taking the minimum so an older suite never masks a future eligible refresh (`#3265`).
