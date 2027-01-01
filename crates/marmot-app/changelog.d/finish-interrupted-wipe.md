### Fixed

- "Sign out and wipe" is no longer forgotten when the app is closed or killed while it still waits on the account's other
  devices or the relays, which can take a minute or more. The wipe is noted in the account's directory first, and the next
  start removes the account and its keys from this device. Before, the account was open again with its keys and history.
