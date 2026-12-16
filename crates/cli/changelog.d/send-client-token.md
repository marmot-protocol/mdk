### Added

- `wn messages send --client-token <token>` sends a message at most once: repeating the command with the same token and
  text, also after a crash or a restart, sends nothing new and answers for the same message. `wn messages send-status
  <group-hex> <token>` reports what became of such a send.

### Changed

- `wn messages send` refuses text that holds a separate `--client-token` or `--client-token=<token>` argument, as it
  does for `--reply-to`: a flag placed after the text would otherwise be sent as text.
