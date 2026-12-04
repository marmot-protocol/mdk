### Fixed

- Foreground sends finish a deferred-message retry that has already started, even if it runs past the time budget. Later messages remain eligible for the next sweep (mdk#3500).
