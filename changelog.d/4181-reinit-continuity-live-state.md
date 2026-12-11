### Fixed

- **`ReInit` continuity live state and durability (`marmot-app`, `storage-sqlite`, `cgka-engine`)**: An archive whose caller stops waiting still announces `ArchiveChanged`, and mute updates name the chat's head. A crash right after a stitch no longer loses the head's push-token share or leaves one owed to a replaced hop, and a sync checkpoint with every `ReInit` edge already stitched finds that in one query. A forget whose trailing `ReInit` offer sweep fails no longer reports an error for a wipe that already happened (#4181).
