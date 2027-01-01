### Added

- Added `wn groups confirm-resync <group-hex> --confirm` and `wn groups cancel-resync <group-hex>` (both daemon-required via `wnd`, failing with `daemon_required` in one-shot mode) for `marmot#574` pre-grant sibling chat recovery confirmation and cancellation, and updated `wn groups recovery-status` to distinguish pre-grant confirmation (`awaiting_grant_confirmation`) from post-grant Welcome confirmation (`awaiting_confirmation`) and surface `delivery_unverified` notices (`#5252`).
