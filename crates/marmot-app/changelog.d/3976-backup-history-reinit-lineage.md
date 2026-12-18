### Breaking changes

- Encrypted backup indexes become version 2 when they carry `ReInit` lineage between backed-up chats; older readers refuse a version 2 index. Without lineage they stay version 1, byte for byte (`Part of #3976`).

### Changed

- History bundles for a replaced group become version 2 with the lineage path to the chat they are delivered for; a chat's own bundles stay version 1, byte for byte. Restore and history import link the replaced groups to the held chat in the same transaction as their rows, after checking the last link against the chat's MLS-authenticated `ReInit` origin (`Part of #3976`).
