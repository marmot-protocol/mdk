### Fixed

- `download_media` no longer fetches an attachment while the chat is a pending invitation; it fails with `MediaUnfetchable` and contacts no server. Offer the download once the user accepts. This covers direct downloads only; the transfer controls are unchanged.
- The display text of `MediaUnfetchable` no longer blames the locator policy for every refusal. It is now `media cannot be fetched: {details}`, and `details` names the reason.
