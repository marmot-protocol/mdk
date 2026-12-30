### Added

- `Engine::ensure_hydrated_batch` returns a result for each group in order. Background session hydration uses it to commit up to four validated tree markers together, reducing durable commits on first open. Storage providers can opt in through `MemberValidationCacheStorage::try_put_validated_tree_markers`. The default skips this optional write.
