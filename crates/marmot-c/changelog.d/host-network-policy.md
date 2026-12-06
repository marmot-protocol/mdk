### Added

- `marmot_set_network_policy`, `marmot_validate_network_policy`, `marmot_network_status` and `marmot_check_network_policy` with `MarmotNetworkPolicy`, `MarmotNetworkStatus` and `MarmotNetworkCheck`. Call `marmot_set_network_policy` before `marmot_client_new*` so no connection is made under another policy.
- `MARMOT_STATUS_INVALID_NETWORK_POLICY` (136).
