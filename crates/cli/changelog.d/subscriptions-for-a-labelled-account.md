### Fixed

- `wnd` subscriptions (`messages subscribe`, `message timeline subscribe`, `chats subscribe`, `groups subscribe-state`)
  and `users search` no longer fail with "unknown account" in a home whose account is stored under a label instead of
  its account id, as homes made by another host are.
