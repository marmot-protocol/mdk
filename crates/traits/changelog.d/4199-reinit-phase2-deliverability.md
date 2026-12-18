### Breaking changes

- `ReInitAutoUpgrade` has a new `undeliverable: Option<ReInitPhase2Undeliverable>` field, the reason its last due Commit was held because Phase 2 could not reach every member; struct literals must set it (#4199).
