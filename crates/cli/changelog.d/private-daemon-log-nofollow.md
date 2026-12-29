### Security

- On Unix, `wn daemon start` now requires `wnd.log` to be a regular file at mode `0600` and refuses a symlink or non-regular file in its place (ancestor symlinks in `--logs-dir` remain allowed).
