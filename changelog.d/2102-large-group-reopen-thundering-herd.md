### Fixed

- Fixed large-group post-join maintenance commit and push-announce thundering herds on reopen (`marmot-session`, `marmot-app`): scaled post-join `SelfUpdate` contention jitter and join-window push-announce spread with member count above 10 members (up to 15 min), re-armed stale large-group post-join `Jitter` deadlines expired during offline/restart gaps instead of firing simultaneously at reopen, and reset `MaintenancePhase::Retry` obligations with no in-flight `SelfUpdate` evolution back to `Quiet` on valid peer state-bearing input (#2102).

### Added

- Exposed `AccountCatchUpFailure::classification(&self) -> SyncFailureClassification` on `marmot-app` so callers and conformance probes can distinguish account-worker timeouts from transport or storage catch-up failures (#2102).
