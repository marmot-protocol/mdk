### Breaking changes

- `storage-sqlite`: `mark_push_registration_share_attempted` and `mark_push_registration_removal_attempted` return
  whether the attempt is the first since the share or removal was last queued, in place of `()` (`#5101`).

### Added

- `marmot-session`: `AccountDeviceRuntime::outbox_will_send_push_gossip` says whether push gossip to a group goes out by
  itself as soon as a relay the group uses answers, so that nobody needs to send it again (`#5101`).
- `cgka-engine`: `has_queued_intent_awaiting_preparation` says whether a new send to a group would join the queue behind
  another one (`#5101`).
