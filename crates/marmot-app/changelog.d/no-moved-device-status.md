### Changed

- A device that moved to another device group no longer tells the group it left. The devices there keep listing it, as inactive after 30 days without hearing from it, and remove it after 90 unless it is kept while inactive. Before, they listed it as `Moved` and removed it by themselves.

### Fixed

- A finished move no longer waits without end for an old device group that cannot be reached or opened. The device forgets its old copy once its unsent work there is out, after an hour at most.
