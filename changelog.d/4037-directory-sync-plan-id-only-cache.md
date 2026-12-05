### Fixed

- Changed directory sync planning to read only normalized account IDs instead of loading and deserializing full profiles, follow lists, and relay-list JSON payloads, enabled prepared-statement caching with SQLite QPSG on per-account directory caches, and batched full directory cache scans into three snapshot queries (#4037).
