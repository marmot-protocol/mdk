### Changed

- New account databases open faster. SQLite applies the schema through migration 264 in one transaction instead of
  replaying 37 migrations after the initial setup. Existing databases follow the same upgrade path as before.
