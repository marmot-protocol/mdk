### Fixed

- A durably submitted message no longer waits while the account shares push tokens, its own or those of other members, with chats whose relays do not answer: the push pass gives way to it and carries on later. Push gossip that is still unsent also goes out after the other unsent messages of its chat, and no longer holds them back (`#5091`).
