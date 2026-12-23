### Fixed

- Signing back in to a signed-out account by its public key keeps the relay lists the account already published, instead of replacing them with the relays passed to `login`. When relays are passed, it now looks first and publishes only missing lists, and only when `publish_missing_relay_lists` is set, as private-key sign-in does. When none are passed, publishing the initial KeyPackage can still publish MDK's configured relays for lists it confirms are missing, as before (#4867).
