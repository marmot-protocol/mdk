### Fixed

- During sign-in, one setup run now looks up the account's relay list once and reuses it across the profile, follows,
  and relay list checks instead of repeating the lookup, and the optional profile and follows checks skip a relay that
  already failed in that run when another relay answered. With one dead discovery relay, the calculated wait drops from
  57 seconds to 26 seconds. The relay list and inbox checks still test every relay the account declares, and a skipped
  relay still counts as unanswered so a record is never reported missing because of it. After setup saves a change, the
  next checks always ask the relays that accepted it. Kept answers are never saved, expire after five minutes, and are
  not reused after retry, cancel, or restart. (`#4836`)
