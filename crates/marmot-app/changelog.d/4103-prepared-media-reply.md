### Added

- `MarmotAppRuntime::submit_prepared_media_reply_snapshot` admits an uploaded media snapshot as a reply under a stable client token, with `submit_reply`'s `e` and `q` tags and target rule. It consumes the captured draft only while that revision is current and replies to the same target, so a newer or cleared composer draft no longer fails a media reply or its retry with `MessageDraftRevisionConflict` (`#4103`).
