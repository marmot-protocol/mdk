### Added

- Added batched `Marmot::refresh_profiles(account_ref, account_id_hexes)` (and C ABI `marmot_refresh_profiles`) to refresh up to 100 kind:0 profiles in one batched relay lookup using MDK-selected relays for `account_ref` and return the refreshed `CachedIdentityProjectionFfi` rows in input order (`#3692`).
