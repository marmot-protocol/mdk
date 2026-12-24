### Fixed

- After a restart, a connected relay is asked for missed history at once, even if an earlier outage left it on a stored wait of up to an hour. Before, new messages in the affected groups could be held back until that wait ran out (`#4908`).
