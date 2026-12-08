### Fixed

- Messages and attachment transfers no longer wait for a background history recovery to finish. On accounts with many groups, recovery could keep the account worker busy for minutes after startup or a reconnect, and every queued send on the account waited until it ended. The worker now serves sends and attachment passes ahead of recovery and still gives recovery a turn on every pass (#4091).
