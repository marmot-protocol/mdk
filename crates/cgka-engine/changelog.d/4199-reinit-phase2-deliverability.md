### Added

- `measure_reinit_phase2_before_commit` measures the Phase 2 Welcomes a `ReInit` would send, inline and with the ratchet tree by reference, before its Phase 1 Commit and without writing anything (#4199).

### Fixed

- Abandoning a `ReInit`'s Phase 2 (dismissed, past its deadline, or lapsed) deletes the staged successor's MLS state and condemns its unreleased ratchet-tree blob (#4199).
