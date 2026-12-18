### Fixed

- The device that ran a `ReInit`'s Phase 2 retries projecting the successor chat with the rest of its retained maintenance batch when that projection fails, instead of staying on the reinitialized predecessor, whose sends fail, until the account reopens (`Fixes #4195`).
