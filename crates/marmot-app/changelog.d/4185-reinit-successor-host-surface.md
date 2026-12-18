### Breaking changes

- Added `AppGroupRecord.successor_group_id_hex` and `AppGroupRecord.successor_status` (`AppReInitSuccessorStatus`: `Awaiting`, `NotReceived`, `Dismissed`). A reinitialized group whose successor has not joined names that successor, and reads `NotReceived` once `REINIT_SUCCESSOR_NOTICE_DELAY_SECS` (one day) passes or the successor can no longer arrive, so hosts can show the "successor group not received" notice (#4185).

### Added

- Added `MarmotAppRuntime::dismiss_reinit_successor_notice`, which dismisses that notice through the engine's `dismiss_reinit_predecessor`: the resumption secret and unused `ReInit` offers are erased now, and the group reads `Dismissed` (#4185).
