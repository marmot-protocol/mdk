### Breaking changes

- Once an account database upgrades to migration 0275, older builds that only support migrations through 0274 or earlier refuse to open it.

### Fixed

- Account schema migration `0275_retry_blocked_profile_pictures` queues every permanently refused profile picture for one more try, so pictures refused because of a server's redirect to its own storage host load after the update (`#5254`).
