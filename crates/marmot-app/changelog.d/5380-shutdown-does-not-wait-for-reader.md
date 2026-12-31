### Fixed

- Runtime shutdown no longer starts a queued local send that was just selected or blocks in direct worker-loop read-state publishes behind a concurrent read-only database search (`#5380`).
