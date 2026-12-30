### Breaking changes

- Once an account database upgrades to migration 0275, older builds that only support migrations through 0274 or earlier refuse to open it.

### Fixed

- Account schema migration `0275_retry_blocked_profile_pictures` queues permanently refused profile pictures recorded under restricted fetch (`restricted_refusal = 1`) for live, non-left/non-removed owners for one more try, so pictures refused because of a server's redirect to its own storage host load after the update without reviving orphaned or unrelated unrestricted refusals (`#5254`).
