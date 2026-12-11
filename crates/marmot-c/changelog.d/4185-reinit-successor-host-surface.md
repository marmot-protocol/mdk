### Breaking changes

- Added `successor_group_id_hex`, `has_successor_status` and `successor_status` (`MarmotReInitSuccessorStatus`) to `MarmotAppGroupRecord`, changing its C struct layout and that of the types that embed it (#4185).

### Added

- Added `marmot_dismiss_reinit_successor_notice` (#4185).
