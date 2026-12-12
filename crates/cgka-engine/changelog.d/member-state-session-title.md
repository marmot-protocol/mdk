### Added

- The engine can advertise `MEMBER_STATE_COMPONENT_ID` (`0x8015`) and never requires it in a GroupContext. A kind-491
  application message is encrypted only into an epoch whose every leaf advertises it; otherwise the send fails with
  `AppMessageUnsupportedByMembers`, and a queued one is retired at drain as `QueuedIntentRefused` with reason
  `app_message_unsupported_by_members` (#3892).
