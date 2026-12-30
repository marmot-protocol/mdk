### Fixed

- This device's own key rotation, group upgrade and activation commits in a chat now wait while it uploads media there,
  so a slow upload is no longer encrypted and uploaded again because of them. They wait for at most an hour, and a
  rotation the user asks for does not wait. A waiting rotation now reports `caller_hold` as its `last_failure_code`,
  also when it waits for an epoch gap, which reported `epoch_gap_hold` (`#4161`).
