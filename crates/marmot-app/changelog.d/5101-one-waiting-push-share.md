### Fixed

- While a push-token share or removal waits for a chat's relays, a retry adds no further copy of it; each retry used to
  add one. Once the outbox has delivered what waited, the device sends the share or removal once more, for the chat as it
  is by then. If a relay stops answering while the device stays connected, a changed token can reach the chat up to an
  hour after the relay answers again, because the outbox waits up to that long between its attempts (`#5101`).
