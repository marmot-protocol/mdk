### Breaking changes

- Added account-database schema migration `0245_ratchet_tree_reference_receive`, creating `held_ratchet_tree_welcomes`, `ratchet_tree_blobs`, and `expired_ratchet_tree_invites`. Older binaries refuse schema version 245; schema downgrade is not supported (`#3516`).

### Added

- Added `SqliteAppStorage` helpers for R10-bounded held external-tree Welcomes, atomic held-to-sibling-stash transfer, verified encrypted blob LRU caching, and bounded/age-pruned Decision 7 expired-invite notices (`#3516`).
