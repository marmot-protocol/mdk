### Added

- Added batched `Marmot::refresh_profiles(account_ref, account_id_hexes)` (and C ABI `marmot_refresh_profiles`) to refresh up to 100 kind:0 profiles in batched relay queries using MDK-selected relays for `account_ref` (directory/default relays, the account's safe NIP-65 write relays, and cached safe NIP-65 write relays for requested peers, queried in bounded waves of up to 16 endpoints) and return the refreshed `CachedIdentityProjectionFfi` rows in input order (`#3692`).
