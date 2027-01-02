### Fixed

- When a message has several edits from the same second, the one with the lowest event id is now shown, as the Marmot
  specification requires, so every client shows the same text. `message_edit_history` lists that edit last. The first
  open after the update corrects messages already stored with such a tie, and their chat-list previews.
