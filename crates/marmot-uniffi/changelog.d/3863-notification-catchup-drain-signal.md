### Breaking changes

- `Marmot::catch_up_accounts` now returns a monotonically increasing `u64` `catch_up_id` instead of `()`, and `MarmotEventFfi` gains `CatchUpCompleted { catch_up_id }`. Regenerate bindings with the matching library (`#3863`).

### Added

- `NotificationsSubscription::next_event` and `NotificationSubscriptionEventFfi` (`Notification { update }` and `DrainedThrough { catch_up_id }`) signal when a `catch_up_accounts` batch has been completely resolved on the notification stream, while keeping `NotificationsSubscription::next` unchanged (`#3863`).
