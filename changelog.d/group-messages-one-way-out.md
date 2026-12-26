### Breaking changes

- `transport-nostr-adapter` / `transport-nostr`: `receive` on `NostrTransportAdapter` and on
  `MarmotRelayPlaneAccountAdapter` hands out inbox messages only. Group messages reach a consumer only through the
  ingress that `open_replay_ingress` on the same type opens; an account without one no longer gets them from the
  delivery queue (mdk#4936).
