### Fixed

- Group invites and single-account KeyPackage lookups work for people whose write relay list names more than 16 relays. Published relay-list reads ask up to 32 relays in one read sharing a single settling deadline, and keep unread relays past 32 from producing a false missing-KeyPackage verdict (`#3907`).
- Group invites find people whose NIP-65 relay list is only on a discovery indexer. Previously the indexers were asked only when the inbox list was missing, so a KeyPackage on the person's own relays was reported missing (`#4921`).
