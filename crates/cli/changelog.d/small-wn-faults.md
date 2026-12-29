### Fixed

- `wn messages search --limit N` and `wn messages search-all --limit N` return the newest matches. They returned the oldest.
- `wn groups relays` names every relay of the group. It showed only the first.
- `wn relays health --check` without `wnd` works although another account cannot start, for example because its database is damaged.
- `wn daemon status` says `daemon not running` only when nobody listens on the socket. It said so too when it could not reach a running `wnd`, and now fails then. It also fails when `wnd` does not answer within a minute, instead of waiting without end. For a stopped daemon with `--socket`, it shows the home, pid file and log of the selected home, no longer of the socket's folder.
- A command that reaches `wnd` at its connection limit fails with `server_busy`. It could fail with a connection error instead, on Linux nearly always.
