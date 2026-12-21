### Fixed

- Skipped future-dated profile and relay declarations during existing-key onboarding with an advisory `FutureDated` finding instead of stalling on `RetryableFailure`, while preserving signed-inbox observation evidence so automatic inbox creation never overwrites a seen list, and cleared future-dated cached relay lists after backward clock corrections in `nostr-directory` so eligible records can replace them (`#3726`).
- Distinguished device connectivity loss from dead declared relays during onboarding by re-checking a discovery relay that just answered before emitting `DeclaredRoute / NoUsableRoute` and offering relay edits (`#3728`).
- Persisted manual onboarding relay-repair acknowledgments before local directory ingestion so a post-ACK ingestion error or restart resumes local completion without re-publishing (`#3730`).
