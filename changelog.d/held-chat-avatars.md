### Security

- MDK no longer fetches a pending invitation's avatar or group image before the user accepts it or the host requests that image, so an inviter's picture server does not learn the invitee's address or activity. The same hold covers chats the account declined, left or was removed from, and direct chats with a blocked peer. Acceptance, rejoining or unblocking restores automatic fetching; `request_avatar_assets` still fetches a held target on demand.
