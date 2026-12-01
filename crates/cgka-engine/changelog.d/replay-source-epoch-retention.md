### Breaking changes

- `OpenMlsReplayObservation::ApplicationProcessed::retention` is now `Option<AppMessageRetentionDecision>` instead of
  `AppMessageRetentionDecision`, matching direct ingest when a late application's historical source-epoch anchor is
  unavailable rather than substituting the tip epoch's retention policy (#2419).

### Fixed

- OpenMLS replay, canonical convergence apply, and background canonical application drain now resolve message
  retention from each application's authenticated source epoch (tracking in-pass epoch transitions and pre-capturing
  late source-epoch metadata from retained anchors even when no new commits merge) and emit `None` when the
  historical anchor has been pruned (#2419).
