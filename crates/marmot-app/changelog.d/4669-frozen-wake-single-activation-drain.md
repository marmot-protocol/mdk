### Fixed

- Reuse a healthy, unconsumed `CursorPersistence::Frozen` startup transport activation and drain for the first post-startup `CatchUp` (`collect_notifications_after_wake()` / `catch_up_accounts()`) instead of tearing down and reinstalling relay subscriptions and draining a second time, while keeping fresh activation and drain on subsequent wakes of a reused runtime (`#4669`).
