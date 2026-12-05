### Breaking changes

- Changed `transport_nostr::DirectoryRelayPlaneEvent::Record` to wrap `VerifiedDirectoryRelayEventRecord` instead of `DirectoryRelayEventRecord`, preventing callers from constructing or deserializing unverified live directory notification records (#4037).

### Fixed

- Filtered live directory notifications against active subscriptions before cryptographic verification, cached verified `(event_id, pubkey, sig)` Schnorr results in the directory forwarder while preserving unconditional `verify_id()` checks on every event copy, and skipped redundant `to_verified_nostr_event()` re-verification during verified live batch ingestion (#4037).
