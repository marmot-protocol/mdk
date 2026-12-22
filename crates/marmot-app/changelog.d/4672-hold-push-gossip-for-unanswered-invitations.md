### Security

- Hold this device's push registration, token announces and repair lists back from a group until the user accepts its invitation. Joining on the Welcome used to share the token with the group before the user answered, and declining did not stop its members from having it. Accepting on this or a linked device now shares the current registration, and declining publishes only the departure, unless an earlier version already shared the token, which is then withdrawn (`#4672`).

### Changed

- `PushRegistrationShareOutcome::pending_groups` no longer counts a group whose invitation is unanswered (`#4672`).
