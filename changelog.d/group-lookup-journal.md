### Changed

- Group creation and invitations skip unused KeyPackage selection after multi-author reads and avoid saving the same relay lists twice. The lookup rechecks replacements and deletions before returning devices. An eviction marker that lost its deletion target can block a cache write without blocking a fresh relay result. Relay coverage is unchanged.
