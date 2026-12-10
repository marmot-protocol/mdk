### Changed

- Encrypted backup indexes become version 2 when they carry `ReInit` lineage between backed-up chats, and history bundles for a replaced group become version 2 with the lineage path to the chat they are delivered for; both stay version 1, byte for byte, without lineage. Restore and history import link the replaced groups to the held chat in the same transaction as their rows, after checking the last link against the chat's MLS-authenticated `ReInit` origin. Older readers refuse version 2 backup indexes (`Part of #3976`).
