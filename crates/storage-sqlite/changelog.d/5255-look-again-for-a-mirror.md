### Changed

- Under `TrustedServersOnly`, an automatic attachment of a message less than five minutes old that returns HTTP 404
  (missing blob) from trusted servers is looked up again after the message's age clamped between 15 seconds and two
  minutes before parking for good, since the sender may still be mirroring a large file. Terminal integrity or
  non-404 protocol failures stay out of mirror wait and park immediately. While waiting it shows as
  `PolicyBlocked(UntrustedHost)`; a tap or explicit Retry starts immediately when parked or joins a live lookup so
  sender-locator fallback starts once that lookup settles, switching to `AllowSenderLocators` starts it at once, and
  missing-blob or interrupted delayed lookups spend none of a host-managed row's acquisition attempts, only its
  network requests (`#5255`).
