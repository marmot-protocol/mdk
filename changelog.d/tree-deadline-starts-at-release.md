### Breaking changes

- `cgka-engine` and `marmot-session`: `carry_sibling_welcome`, `carry_sibling_recovery_welcome` and the two methods that
  reserve their carriers take the `OwedSiblingWelcome` that is sent instead of its id, because its content names the
  deadline that the delivery is released with.
- `cgka-engine` and `marmot-session`: `bind_sealed_ratchet_tree_welcomes` takes each release by the `local_id` of its
  Welcome instead of by the blob.
- `cgka-traits`: `RatchetTreeCustodyStorage::release_ratchet_tree_blob` is now `release_ratchet_tree_delivery`, which
  releases one invitation, named by its KeyPackage, and no other that shares the blob.

### Fixed

- An invitation that refers to an uploaded copy of a large group's member data now stays usable for a full 30 days after
  it was sent. The time used to run from the moment the group change was confirmed, or from the first invitation sent for
  it, so one that waited for another device or a relay lost that time, and its data could be deleted before it left.
