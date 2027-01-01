### Breaking changes

- `cgka-traits`: `SendIntent` gains `FinishUndoneLeaves`, which the engine queues by itself. Exhaustive matches have to name it.
- `CanonicalizationResult` gains `undone_leaves: Vec<LeafDeparture>` and `OpenMlsReplayObservation::CommitStaged` gains `departures: Vec<LeafDeparture>`. Code that builds or fully matches either has to name the new field.

### Fixed

- A member who left no longer stays in the group when the commit that carried out the leave loses a fork. The member's own device had already closed its copy and never asked again, so the others kept encrypting for it. Now an admin's device removes the member once it settles on the winning branch. This needs an admin device that received the losing commit.
