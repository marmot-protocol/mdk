### Breaking changes

- Account schema migration `0281_private_key_package_sync_state` bumps the account schema version from 280 to 281; older builds supporting only schema versions through 280 refuse to open the upgraded database (`#5230`).

### Added

- Add `last_request_event_id` to `private_key_package_requests` and persist deferred inbound private KeyPackage requests (`private_key_package_deferred_requests`) and `kind:460` hand-off batch ownership (`private_key_package_hand_off_events`) in account app storage so pending bursts and exact `kind:459`/`kind:460` withdrawal and failure recovery survive account reopen and clear on group forget, device-group move, and active device-group reset (`#5230`).
