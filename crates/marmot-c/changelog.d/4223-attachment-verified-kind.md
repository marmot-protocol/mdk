### Breaking changes

- Added `verification` (`MarmotAttachmentVerification`: `kind`, `declared_media_type`, `declared_match`, `open_class`, `file_name`) to `MarmotAttachmentLocalAsset` (nullable), `MarmotAttachmentHandoff` and `MarmotMediaDownloadResult`, and `display_name` to `MarmotMediaAttachmentReference` (output only; ignored and may be NULL on input), changing those structs' layouts. Added the enums `MarmotAttachmentKind`, `MarmotAttachmentDeclaredMatch` and `MarmotAttachmentOpenClass` (#4223).
