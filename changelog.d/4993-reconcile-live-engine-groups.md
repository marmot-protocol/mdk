### Fixed

- Refresh all engine-owned group fields (including the admin list, profile, and routing metadata) from MLS when reconciling already-projected groups on account open, instead of only member counts, so reopening an account repairs stale group projections rather than persisting an old admin list (`#4993`).
