### Breaking changes

- `DeviceLinkOp` gains `ReportMismatch` and `ReportPromptMismatch`; exhaustive Rust matches must add them. No public function takes or returns this type.

### Added

- `report_device_link_mismatch` on the new device and `report_device_link_prompt_mismatch` on the one already signed in, for a user who says that the emoji differ while linking. Both devices then show `CodesDiffer`; after `cancel_device_link` or `decline_device_link` the other device shows only `CancelledElsewhere`.

### Fixed

- A device making a link of its own ignored a cancel from another device it was comparing codes with, and went on showing the code until time ran out. The prompt now ends with the reason the other device sent.
