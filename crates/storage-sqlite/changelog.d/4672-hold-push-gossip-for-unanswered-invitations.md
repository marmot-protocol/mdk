### Changed

- `pending_push_registration_shares`, `has_pending_push_registration_work`, `mark_push_registration_shared` and `push_gossip_timing_pending` leave out groups whose invitation is unanswered; their queued rows stay stored and count once the invitation is accepted (`#4672`).
