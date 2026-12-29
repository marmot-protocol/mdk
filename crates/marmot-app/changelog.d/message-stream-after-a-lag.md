### Fixed

- A message subscription that fell behind now gets the messages that arrived since it opened, and no others. With `limit` 0 it got every stored message as new. With any other limit it could miss a message that was written before the newest one it started from but arrived later. `wn messages subscribe` uses it.
