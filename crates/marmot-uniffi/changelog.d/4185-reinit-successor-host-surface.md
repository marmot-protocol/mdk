### Breaking changes

- Added `AppGroupRecordFfi.successor_group_id_hex` and `AppGroupRecordFfi.successor_status` (`ReInitSuccessorStatusFfi`: `Awaiting`, `NotReceived`, `Dismissed`) for a reinitialized group whose successor has not joined, so hosts can re-key their own per-chat state and show the "successor group not received" notice (#4185).

### Added

- Added `Marmot::dismiss_reinit_successor_notice` to dismiss that notice (#4185).
