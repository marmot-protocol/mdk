### Breaking changes

- `MarmotAppRuntime::attachment_local_assets` returns `AttachmentLocalAsset` (`reference`, `byte_count`, `verification`) instead of `RetainedAttachmentAsset`, and `AttachmentHandoff` gains `verification` (#4223).

### Added

- Added `AttachmentVerification`: an attachment's `AttachmentKind` sniffed from its verified bytes (JPEG, PNG, GIF, WebP, HEIC, AVIF, MP4, M4A, MP3, Ogg, WAVE, PDF, plain text, ZIP, APK, executable, unknown), whether it matches the declared type (`AttachmentDeclaredMatch`), what opening it does (`AttachmentOpenClass`: `Media`, `Document`, `Archive`, `RunsCode`) and the `file_name` for any file written from it. Local assets and handoffs carry it; `AttachmentVerification::of_bytes` judges a body in memory (#4223).
- Added `display_file_name`, a sender's file name made safe to show: last path component, no control, bidirectional or invisible characters, at most 128 bytes (#4223).

### Fixed

- A handoff copy takes the extension of the kind its bytes are, never the sender's alone: a package declared and named as a photo is copied as `.apk`, and a photo named `x.apk` as `.jpg` (#4223).
- Received `dim` and `thumbhash` hints out of bounds (`dim` other than `<width>x<height>` with sides 1..=65535, `thumbhash` other than 1..=64 base64 characters) are dropped before they reach hosts; the attachment is kept (#4223).
