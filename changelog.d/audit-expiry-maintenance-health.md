### Added

- Usage diagnostics now report `mdk_maintenance_health` for local audit expiry.
  The event shows whether cleanup is progressing or stalled, with bucketed ages
  and counts and no segment identifiers. Users who opted in must accept the
  expanded scope before usage diagnostics resume.
