### Added

- `Marmot::send_custom_event_to_members_with_client_token` exposes durable token-bound custom event sends restricted to an allowed list of member account public keys, settling to `LocalSendStatusFfi::RefusedNewMembers` if an unlisted account is present in the selected encryption epoch right before encryption (`#3913`).
