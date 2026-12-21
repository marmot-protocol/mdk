### Added

- `marmot_catch_up_accounts_with_id` runs catch-up and writes the ID used by drain markers (`#3863`).
- `marmot_subscribe_notification_events` opts in to catch-up drain markers alongside notification candidates. Read with `marmot_notifications_subscription_next_event` and free the result with `marmot_notification_subscription_event_free`. `marmot_subscribe_notifications` keeps delivering notification candidates alone (`#3863`).
