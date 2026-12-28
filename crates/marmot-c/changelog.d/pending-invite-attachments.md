### Fixed

- `marmot_download_media` no longer fetches an attachment while the chat is a pending invitation; it returns `MARMOT_STATUS_MEDIA_UNFETCHABLE` and contacts no server. Offer the download once the user accepts.
