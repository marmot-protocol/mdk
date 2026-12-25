### Fixed

- `peer_pq_key_alerts` no longer waits for the account's running work, such as a long catch-up, and no longer fails after 10 seconds when that work takes longer. Apps read it when a chat, an invite or a profile opens, so a busy account showed a key-check error and kept Accept disabled. It now answers at once from the account's last published state, and accepting an invite still checks the keys itself (#4819).
