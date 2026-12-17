### Breaking changes

- `CatchUpAccountsSummary` now includes `catch_up_id: u64`.

### Added

- `MarmotAppRuntime::subscribe_notification_events` opts in to `NotificationSubscriptionEvent` (`Notification` and `DrainedThrough { catch_up_id }`) via `recv_event`. Hosts can release push wake locks as soon as their catch-up batch resolves. `subscribe_notifications` keeps delivering notification candidates alone (`#3863`).
