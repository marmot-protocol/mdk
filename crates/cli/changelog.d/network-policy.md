### Changed

- `wn settings` and `wn reset` run before the app is built, so an unreadable saved network policy no longer blocks them. `wn reset --confirm` removes the network policy key before wiping local data, keeps the home directory and its runtime lock file, and refuses while `wnd` or another client is using the home. If the shared store is unreadable, the command still wipes the data and warns that a keyring entry may remain.
- `wnd` refuses to start if it cannot install the saved network policy. It does not publish a socket or PID file in that case.
- `wn daemon status` reports the resolved installation directory even when `wnd` was started with a relative `--home`.
