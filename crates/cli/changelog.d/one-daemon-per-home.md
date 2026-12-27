### Fixed

- `wnd` refuses to start when another daemon already serves its home, also on a socket of its own. Until now both ran the same accounts on the same files, and the second one replaced the first one's recorded socket, so `wn` without `--socket` no longer found the first.
