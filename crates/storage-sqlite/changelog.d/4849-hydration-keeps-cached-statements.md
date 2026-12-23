### Fixed

- Loading a group's messages at startup no longer makes SQLite recompile every cached query on the account connection, so an account with many groups becomes ready sooner (`#4849`).
