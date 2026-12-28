### Changed

- While `wnd` runs, `wn sync` compares the last 30 days with the account's relays, for up to a minute, instead of
  reading everything they keep. If a minute is not enough, it fails with the code `full_history_repair_deadline` and
  what it found so far: run it again. Only relays that support NIP-77 can compare. From the others it reads what the
  daemon has not read yet of the account's groups, but no invitation that it missed. To read everything again, stop the
  daemon first. Without a daemon nothing changes (mdk#4936).

### Fixed

- While `wnd` runs, whoever subscribes to the daemon hears of the messages and invitations that `wn sync` finds. It used
  a second session beside the daemon's own, told nobody, and restarted the account in the daemon afterwards (mdk#4936).
