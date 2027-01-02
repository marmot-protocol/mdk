### Breaking changes

- `GroupStorage` has two new required methods, `high_water_tip_epoch` and `put_high_water_tip_epoch`. `CanonicalizationState` has a new field, `pass_base_epoch`.

### Fixed

- A group no longer stops for good when its tip falls back an epoch because a branch with more active members won, and a late commit from an already deleted epoch then arrives. The engine now stores the highest epoch each group has settled and measures every "too old" limit from it, so old commits and messages stay too old after the tip falls and after a restart. Until every member has this version, updated and older members can rarely disagree about such a commit (marmot#593, marmot#601).
