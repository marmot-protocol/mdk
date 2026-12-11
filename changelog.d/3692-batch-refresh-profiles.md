### Added

- Added batched `Marmot::refresh_profiles(account_ref, account_id_hexes)` (and C ABI `marmot_refresh_profiles`) to refresh up to 100 kind:0 profiles in batched relay queries using MDK-selected relays for `account_ref` (trusted directory/default and account NIP-65 write relays for the batch plus bounded author-scoped peer NIP-65 outbox queries) and return the refreshed `CachedIdentityProjectionFfi` rows in input order (`#3692`).
