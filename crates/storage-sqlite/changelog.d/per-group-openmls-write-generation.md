### Changed

- `SqliteAccountStorage` implements `mls_group_write_generation`: a group's generation moves on writes to its own OpenMLS rows, on rollbacks, snapshot restores and other whole-store writes, and on commits from other connections, but not on another group's writes, rows no group owns, or snapshot and checkpoint capture or release. `mls_write_generation` and `past_peel_context_generation` are unchanged.
