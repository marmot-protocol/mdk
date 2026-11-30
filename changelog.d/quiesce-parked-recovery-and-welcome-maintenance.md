### Fixed

- Quiesced three permanent 15-second background wake loops: watched Welcomes held by fanout backoff, route-retry pacing, or detached publishes now schedule maintenance at their stored retry/expiry times; parked `Unrecoverable` groups and manual rejoin offers awaiting explicit confirmation no longer keep session maintenance owed; and parked (`NeedsDeepRepair`) epoch-gap demands no longer keep the 15-second recovery seam polling.
