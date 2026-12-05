### Fixed

- Included Unix file mode and symlink-aware (`symlink_metadata`) checks in `AccountHome::accounts()` cache validation so loosened permissions are re-tightened and symlinked account records are rejected even within the same filesystem timestamp tick (#4064).
