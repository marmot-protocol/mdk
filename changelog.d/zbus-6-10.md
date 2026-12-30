### Security

- On Linux and BSD, the account key store now requires zbus 6.10 or later
  to prevent malformed D-Bus messages from interrupting access to stored
  keys (RUSTSEC-2026-0740).
