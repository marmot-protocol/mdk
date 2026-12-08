### Breaking changes

- Added `RatchetTreeCustodyStorage` methods and `OutboundRatchetTreeBlob` / `OutboundRatchetTreeBlobMetadata` storage types required of `StorageProvider` backends, plus `confirm_*` / `commit_prepared_founding_create` / outbound reference API updates (`#3516`).

### Added

- Added outbound external ratchet-tree reference preparation, padding/encryption for upload before publish, R8 custody state transitions (never deleted early on completion evidence; condemned on abandonment/rollback/branch loss), R12 expired-invitation observation tracking, Decision 9 Option A mixed-capability founding validation, and `SiblingWelcomeV4` external sibling Add generation (`#3516`).
