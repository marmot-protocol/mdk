### Breaking changes

- `marmot_catch_up_accounts` now takes a trailing `uint64_t *out` parameter receiving the monotonic `catch_up_id`, and `MarmotEvent` appends `MARMOT_EVENT_CATCH_UP_COMPLETED` (`catch_up_id`). Requires the matching header and library (`#3863`).

### Added

- `marmot_notifications_subscription_next_event`, `MarmotNotificationSubscriptionEvent`, and `marmot_notification_subscription_event_free` expose notification candidates alongside `DrainedThrough { catch_up_id }` catch-up drain markers while keeping `marmot_notifications_subscription_next` unchanged (`#3863`).
