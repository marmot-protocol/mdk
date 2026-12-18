### Fixed

- `display_file_name` no longer cuts a long name with no extension to one that reads as having one (`….command` of `….command-notes`) (#4263).
- An Ogg stream that is not audio (Theora video) keeps a sender's `.ogg`, `.oga` or `.ogv` name instead of being written as `.bin`, and Ogg Vorbis no longer keeps `.opus`, which only Ogg Opus does (#4263).
- `AttachmentKind::Mp4` is documented as an MP4 or QuickTime container whose tracks are not read, since an audio-only MP4 is `Mp4` too, not as video (#4263).
