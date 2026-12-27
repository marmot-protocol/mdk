### Fixed

- `wn` finds the daemon of its home when `wnd` uses a socket of its own. Without `--socket`, `wn` used to look only at the default path, so every command ran beside that daemon on the same files, and `wn daemon stop` could not reach it.
- A `wn` command no longer runs beside a daemon that it cannot reach, for example because the socket may not be opened, and `wn daemon start` starts none beside it. Both fail with `daemon_unavailable`. Without a daemon, commands run on their own, as before.
