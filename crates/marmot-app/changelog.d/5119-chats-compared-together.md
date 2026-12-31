### Fixed

- Many active chats now catch up together after a reconnect. On a relay that can compare histories, each chat was compared on its own, one after another, so the last of 16 waited for 15 others. Up to 16 chats now share one comparison and one download of what is missing (`#5119`).
