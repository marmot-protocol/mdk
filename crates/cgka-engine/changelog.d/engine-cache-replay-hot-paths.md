### Changed

- Loaded `MlsGroup`s are now cached per group: a write to one group's OpenMLS state no longer evicts every other group, and the cache evicts its least recently used entry at its 32-group cap instead of clearing itself. Rollbacks, snapshot restores and commits from other connections still invalidate every group.
- Reading member leaves (capability, credential and account-proof checks, Welcome and commit validation, conformance snapshots) borrows them from the loaded ratchet tree instead of round-tripping the exported tree through a JSON value.
- Candidate-branch replay looks up each path's extending commits by source epoch and groups pending messages once per search; branch selection scores each candidate once. Selection, tie-breaking and replay budget accounting are unchanged.
- KeyPackage metadata, device-tag and capability checks on one package decode and verify it once.
