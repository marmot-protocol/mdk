### Changed

- An automatic attachment of a message less than five minutes old that no trusted server has yet is looked up again, after
  15 seconds at first and then after as long as the message is old, up to two minutes, before it parks for good, since
  the sender may still be mirroring it. It shows as `PolicyBlocked(UntrustedHost)` meanwhile, a tap or a switch to
  `AllowSenderLocators` starts it at once, and the lookups spend none of a host-managed row's acquisition attempts,
  only its network requests (`#5255`).
