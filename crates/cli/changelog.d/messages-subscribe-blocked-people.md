### Fixed

- `wn messages subscribe` no longer shows messages from people the account blocked, and shows no more history than
  `--limit` asks for. `wnd` also sent up to 256 recent messages from its own memory, which skipped both rules.
