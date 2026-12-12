### Fixed

- `display_file_name` no longer shows an extension a long name never had: when a name with no valid extension is cut to 128 bytes, any dot-suffix the cut leaves is dropped (`….command` of `….command-notes` shows without it) (#4263).
- An Ogg file whose first packet is not audio (Theora, Skeleton) keeps a sender's `.ogg`, `.oga` or `.ogv` name instead of being written as `.bin`. Its kind stays `Unknown` (#4263).
- Only Ogg Opus keeps an `.opus` name: Ogg Vorbis named `.opus` is written as `.ogg` (#4263).

### Changed

- `AttachmentKind::Mp4` is documented as an MP4 or QuickTime container whose tracks are not read, so it can be audio-only; `Ogg` lists the audio codecs it covers. The UniFFI and C docs say the same (#4263).
