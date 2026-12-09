### Fixed

- After restart, you can send messages and transfer attachments in a ready chat while other chats on the account are opening or recovering history. A send also no longer waits for an unrelated chat to retry a secondary relay that missed an already-published message (#4091).
- Keeping a busy conversation open during catch-up no longer postpones an accepted send until incoming messages stop. Earlier queued changes still take effect before the send.
