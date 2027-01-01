### Fixed

- Fixed `catch_up_group` returning `StillBehind` prematurely when a newly admitted commit is still in its collecting convergence pass while un-swept deferred-peel rows report ready (`#3351`): convergence settlement now waits out the active collecting pass before advancing and checking whether the group caught up.
