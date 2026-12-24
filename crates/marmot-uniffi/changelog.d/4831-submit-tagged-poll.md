### Added

- `submit_tagged_poll` durably admits a poll with a client token and returns `LocalSendAcceptanceFfi` before relay publication, so a host can close its poll editor at once. `local_send_status` or an identical call recovers the poll id after a lost response or restart (`#4831`).
