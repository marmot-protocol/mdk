### Added

- `Marmot::send_prepared_media_reply_with_client_token` admits uploaded media as a reply to `target_message_id` with a stable client token and an optional captured draft revision, so a media reply and its retries no longer depend on `send_message_draft_with_client_token` and fail with `MessageDraftRevisionConflict` once the composer moves on (`#4103`).
