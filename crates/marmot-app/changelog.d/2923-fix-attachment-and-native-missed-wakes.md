### Fixed

- Outgoing attachment upload staging (`SendStaging::stage` and `SendStaging::bind`) now wakes the account worker's attachment pass immediately when staging or binding `outgoing_attachment_uploads` rows, eliminating `watchdog_missed_wake_attachment_pass` misses while uploads are in flight or awaiting promotion (`#2923`, `#3265`).
- The account worker's native-admission path now marks session maintenance due-time dirty when native frames are admitted or produce a sync summary, keeping `SessionMaintenance` aligned with the live-receive path without waiting for the watchdog tick (`#2923`, `#3265`).
