### Fixed

- Fixed `catch_up_group` returning `CaughtUp` prematurely after a partial multi-commit advance while deferred undecryptable messages still hold the group behind: convergence settlement now runs any due epoch-gap handoff before checking the catch-up hold, so `catch_up_group` keeps querying remaining relays (including cooling ones) when time remains and otherwise returns `StillBehind` (`#5130`).
