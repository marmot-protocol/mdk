### Fixed

- `download_media` no longer fetches an attachment while the chat is a pending invitation; it fails with `MediaUnfetchable` and contacts no server. Accept the invitation, then retry. This covers direct downloads only; the automatic and explicit download queue is unchanged.
