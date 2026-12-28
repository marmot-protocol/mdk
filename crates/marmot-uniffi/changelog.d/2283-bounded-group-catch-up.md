### Added

- Exported `Marmot::catch_up_group(account_ref, group_id_hex, max_wait_ms)` and `GroupCatchUpOutcomeFfi` (`NotBehind`, `CaughtUp`, `StillBehind`, `TimedOut`, `Cancelled`) so hosts can run a bounded single-group catch-up before prompting to call `acknowledge_group_catching_up` (`#2283`).
