### Fixed

- Cached `AccountHome::accounts()` with cross-handle epoch and filesystem-metadata validation, latched one-time directory cache cleanup and legacy migration checks per `MarmotApp`, avoided repeated cleanup scans inside `directory_caches()`, and removed a redundant `cached_relay_list_status()` pre-read during live KeyPackage ingestion (#4037).
