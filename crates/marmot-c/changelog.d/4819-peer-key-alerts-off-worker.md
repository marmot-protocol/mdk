### Fixed

- `marmot_peer_pq_key_alerts` no longer waits for the account's running work, such as a long catch-up, or fails after 10 seconds behind it. It answers from the account's last published state (#4819).
