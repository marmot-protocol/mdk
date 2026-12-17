### Added

- `Marmot::catch_up_accounts_with_id` runs catch-up and returns the ID used by drain markers (`#3863`).
- `Marmot::subscribe_notification_events` opts in to catch-up drain markers alongside notification candidates via `NotificationsSubscription::next_event`. `Marmot::subscribe_notifications` keeps delivering notification candidates alone (`#3863`).
