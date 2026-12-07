### Added

- `marmot_send_prepared_media_reply_with_client_token` is the C binding of `send_prepared_media_reply_with_client_token`; free its result with `marmot_local_send_acceptance_free`. Requires the matching header and library (`#4103`).
