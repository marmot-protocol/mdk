### Fixed

- Persist device-link Welcome-wait cancellation in an owner-only account-directory marker before withdrawing the engine expectation so a SQLite withdrawal failure or restart replays the cancellation before admitting any Welcome, and allow cancelling a surviving unjoined Welcome wait after restart.
