### Fixed

- `transport-nostr-adapter`: Joining a group no longer replaces untouched full (`GROUP_BATCH_ROUTES`) or settled partial group-subscription batches when spare relay `REQ` capacity allows, avoiding redundant historical kind-445 event re-downloads from established groups while preserving original lower floors, replay debt, prompt leaves, bounded compaction, and gap-free add-before-close rollback (`#5271`).
