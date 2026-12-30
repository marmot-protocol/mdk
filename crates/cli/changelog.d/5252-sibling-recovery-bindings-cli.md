### Added

- Added `wn groups resync-from-device <group-hex>` (daemon-required via `wnd`, failing with `daemon_required` in one-shot mode) to trigger trusted device-group sibling chat healing, and surfaced `sibling_recovery` in `wn groups recovery-status` human-readable and `--json` output (`#5252`).
