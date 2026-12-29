### Fixed

- `marmot_download_media` no longer fetches an attachment while the chat is a pending invitation; it returns `MARMOT_STATUS_MEDIA_UNFETCHABLE` and contacts no server. Offer the download once the user accepts.
- The transfer controls follow the invitation of the chat's newest group: while it is pending they queue nothing for earlier groups either, and a download already queued or running waits and continues once the user accepts.
- `marmot_request_automatic_attachment` queues nothing new in a chat the account declined, left or was removed from. A request the user makes still works there.
