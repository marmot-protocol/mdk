### Fixed

- Group invites work for people whose write relay list names more than 16 relays. Member lookup now asks up to 32 of them, in parallel requests of at most 16, and reports the lookup incomplete when relays past 32 were left unread (`#3907`).
- Group invites find people whose NIP-65 relay list is only on a discovery indexer. Previously the indexers were asked only when the inbox list was missing, so a KeyPackage on the person's own relays was reported missing (`#4921`).
