### Breaking changes

- Added required `AttachmentLocalAssetFfi.verification`, `AttachmentHandoffFfi.verification` and `MediaDownloadResultFfi.verification` (`AttachmentVerificationFfi`: `kind`, `declared_media_type`, `declared_match`, `open_class`, `file_name`), with the enums `AttachmentKindFfi`, `AttachmentDeclaredMatchFfi` and `AttachmentOpenClassFfi`. Decode and present received attachments by `kind` and name written files from `file_name`, never from the declared type or the sender's name (#4223).

### Added

- Added `MediaAttachmentReferenceFfi.display_name` (defaults to empty on input, ignored there): the sender's file name made safe to show (#4223).

### Fixed

- `AttachmentHandoffFfi.file_name` takes the extension of the kind the bytes are, never the sender's alone (#4223).
