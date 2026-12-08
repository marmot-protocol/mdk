### Breaking changes

- `cgka_traits::engine::SendIntent` adds `ResyncMember` and `cgka_traits::maintenance::GroupEvolutionSemantic` adds `ResyncMember`; exhaustive matches must handle them. `OutboundFanout` stores a `member_resync` marker, read with `is_member_resync` (#4107).

### Added

- Added `resync_member_detailed` (C: `marmot_resync_member_detailed`) and `SendIntent::ResyncMember`: an admin can re-sync one member whose device fell behind. One commit removes each of the member's devices that has a fresh KeyPackage and adds it back, keeping the member's admin role and devices without a fresh KeyPackage. If the app stops before the commit is queued for publishing, reopening drops it; after that, reopening resumes the same commit. The member is never left removed without the add. A re-sync whose Welcome is withdrawn or passes its delivery deadline before any relay accepts the commit rolls back, so the member keeps the working devices. Account storage moves to schema version 255, so an earlier MDK version refuses to open the database (#4107).
- Added `Engine::staged_invite_welcome_states`, which lists the Welcomes staged with a pending commit and their state (#4107).
