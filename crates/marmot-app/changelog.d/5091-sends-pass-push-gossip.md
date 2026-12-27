### Fixed

- A durably submitted message no longer waits while the account shares its push token with a chat whose relay does not answer: the push pass gives way to it and carries on later. Push gossip that is still unsent also goes out after the other unsent messages of its chat, and no longer holds them back (`#5091`).
