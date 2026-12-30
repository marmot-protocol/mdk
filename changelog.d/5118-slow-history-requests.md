### Breaking changes

- `transport-nostr-adapter`'s history sweep and comparison say when a request ran out of time while its events were still arriving. `SliceReply`, `SecondReply` and `IdsReply` gain `Partial`, `SweepEnd` and `CompareEnd` gain `PartialReply`, and `CompareReply` gains `Busy`: exhaustive matches need the new variants. `SweepPolicy` gains `slow_answer`, `ComparePolicy` gains `first_width`, `CompareReport` gains `next_width`, and `SweepStats` and `CompareStats` gain `partial_replies`: struct literals need the new fields (`#5118`).

### Added

- `SweepSink::admit_partial` takes the events of such a reply, and of one the call itself cut. Its default drops them. `narrowed_width` says how wide the next request should be (`#5118`).
