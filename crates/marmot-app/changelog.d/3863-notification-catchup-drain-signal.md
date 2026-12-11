### Breaking changes

- `MarmotAppRuntime::catch_up_accounts` now returns a monotonically increasing `u64` `catch_up_id` instead of `()`.
- `CatchUpAccountsSummary` now includes `catch_up_id: u64`.
- `MarmotAppEvent` adds `CatchUpCompleted { catch_up_id: u64 }`, published on the runtime event broadcast once every running account worker has answered a catch-up pass (`#3863`).

### Changed

- `MarmotAppRuntime::collect_notifications_after_wake` now returns as soon as its catch-up id is drained (unless the wake lagged, in which case it keeps waiting out the budget) instead of sleeping through the full `max_wait_ms` budget when no notification candidates are produced (`#3863`).

### Added

- `NotificationSubscriptionEvent` (`Notification(Box<NotificationUpdate>)` and `DrainedThrough { catch_up_id }`) and `RuntimeNotificationsSubscription::recv_event`, allowing hosts to release push wake locks as soon as a catch-up batch resolves with zero candidates while keeping `RuntimeNotificationsSubscription::recv` unchanged (`#3863`).
