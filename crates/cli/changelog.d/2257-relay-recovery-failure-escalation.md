### Added

- `wn relay-stats` now displays per-relay history recovery failure counters (`failures`, `cooldown_escalations`,
  `unit_breaks`) under opaque device-local `relay#<index>` rows, and `wn relay-stats --json` includes them in
  `recovery` (omitted when empty) (mdk#2257).
