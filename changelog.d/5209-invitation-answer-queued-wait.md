### Fixed

- Linked-device invitation answers parked behind an unsettled device-group epoch now stay dormant while an earlier outbound intent is still queued on the device group, avoiding repeated refusal attempts on unrelated account-worker turns before sending promptly once the queued intent clears (`#5209`).
