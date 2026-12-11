### Changed

- `wn settings` and `wn reset` run before the app is built, so an unreadable saved network policy no longer blocks them. `wn reset --confirm` deletes the root's network policy key from the platform keyring before deleting the root; if the shared store cannot be read, it still deletes the root and reports in `warning` that a keyring entry may remain. It refuses while a client, such as a running `wn daemon`, holds the root.
