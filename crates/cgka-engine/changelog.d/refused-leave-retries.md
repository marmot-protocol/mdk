### Breaking changes

- `Engine::leave_redrive_owed` is now `Engine::leave_redrive_delay_ms`: `Some(0)` where it returned `true`, the time
  left while a refused leave waits for its next attempt, and `None` where it returned `false`. `marmot-session` renames
  its forwards the same way.
- A queued `Leave` retires in the transaction that stores its SelfRemove, so a drained `SendResult::Proposal` no longer
  has an intent to confirm or retire, and `marmot-session`'s `PublishWork::Proposal` loses `queued_intent`.

### Added

- `Engine::leave_proposal_refused` tells a pending leave that no relay took its SelfRemove proposal. Hosts that publish
  proposals without `marmot-session` call it, or the leave stays waiting.

### Fixed

- A leave that every relay refuses is sent again, and an admin's refused step-down no longer repeats about every second.
  Both wait 30 seconds after the first refusal and twice as long after each further one, up to an hour.
