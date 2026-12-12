### Fixed

- Backup restore imports history into post-quantum chats, including chats upgraded to a post-quantum suite. It used to
  look for this device's primary (Ed25519) signature key among a chat's members, which never matches in a post-quantum
  chat, so every such chat counted as one the device had not joined, and its bundles were skipped (#4233).
