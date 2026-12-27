### Added

- Exported `marmot_catch_up_group` and `MarmotGroupCatchUpOutcome` (`NotBehind`, `CaughtUp`, `StillBehind`, `TimedOut`, `Cancelled`) in the C ABI for bounded single-group history catch-up (`#2283`). Rebuild against the regenerated `marmot.h` and matching library to call it.
