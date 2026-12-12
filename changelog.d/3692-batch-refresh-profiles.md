### Added

- Added batched `Marmot::refresh_profiles(account_ref, account_id_hexes)` (and C ABI `marmot_refresh_profiles`) to refresh up to 100 kind:0 profiles in batched relay queries using MDK-selected relays for `account_ref` (up to 16 trusted directory/default and account NIP-65 write relays queried per endpoint for failure isolation plus up to 32 author-scoped peer NIP-65 outboxes capped at 4 per peer) and return the refreshed `CachedIdentityProjectionFfi` rows in input order (`#3692`).
