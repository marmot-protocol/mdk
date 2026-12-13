### Added

- `marmot_probe_relays` with `MarmotRelayProbeList` and `MarmotRelayProbeStatus`; each probe carries the `auth_required`, `payment_required` and `restricted_writes` flags from the relay's NIP-11 document (`#1369`).
- `marmot_update_group_relays` replaces a group's routing relays (admin only, one commit) and `MARMOT_STATUS_INVALID_GROUP_RELAYS` (139) reports a refused list (`#1369`).
