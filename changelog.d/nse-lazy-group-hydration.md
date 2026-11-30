### Changed

- Wake-collection runtimes and clients configured with `CursorPersistence::Frozen` (iOS Notification Service Extension and notification actions) now skip eager per-group MLS hydration on account open and reconnect, keeping lightweight routing indices active and hydrating only the specific group(s) targeted by an incoming push event, notification reply, or group query while suppressing unsolicited outbound fanout wakes, Welcome retries, and push-token gossip retries.
