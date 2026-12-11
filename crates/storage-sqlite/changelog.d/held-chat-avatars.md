### Breaking changes

- Added account schema migration `0253_held_chat_avatars` (schema version 253): triggers that drop or restore automatic avatar work when a chat starts or stops being held, and a one-time drop of avatar work already queued for held chats. Older readers refuse upgraded account databases.

### Changed

- Chat avatar maintenance, the avatar bootstrap pass and identity avatar maintenance no longer queue automatic acquisition for a held chat: a pending invitation, a chat whose membership ended (declined, left or removed), or a chat whose avatar is a blocked peer's picture. They still bind the selected source, so `request_avatar_target` queues it when the host asks. Accepting an invitation, rejoining or unblocking queues the chat's avatar as for any other chat; a decline, removal or block drops queued work for it. A blocked member's registered identity avatars are held the same way in every chat.
