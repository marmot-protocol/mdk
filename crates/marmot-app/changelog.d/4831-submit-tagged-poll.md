### Added

- `submit_tagged_poll` durably admits a poll with a client token and returns its message id before relay publication. The token recovers the same poll after a lost response or restart (`#4831`).
