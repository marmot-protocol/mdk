### Breaking changes

- Account schema migration `0275_retry_blocked_profile_pictures` bumps the account schema version from 274 to 275; older builds supporting only schema versions through 274 refuse to open the upgraded database (`#5254`).

### Fixed

- Account schema migration `0275_retry_blocked_profile_pictures` clears permanently refused profile-picture acquisition rows recorded under restricted fetch (`restricted_refusal = 1`) while leaving `avatar_assets` intact, so visible pending invites and reopened ended chats re-request them cleanly under the updated redirect rule without firing unsolicited startup fetches for hidden, evicted, or unviewed rows (`#5254`).
