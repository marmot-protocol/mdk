### Added

- `Marmot::send_custom_event_to_members_with_client_token` exposes durable token-bound custom event sends restricted to an allowed list of member account public keys, settling to `LocalSendStatusFfi::RefusedNewMembers` if an unlisted account is in the group when encrypted (`#3913`).
