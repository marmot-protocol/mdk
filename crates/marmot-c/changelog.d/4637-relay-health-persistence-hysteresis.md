### Breaking changes

- Appended persisted reachability fields to `MarmotRelayHealthRow`, warning metrics, `dismissed`, `affected_relays_fingerprint`, and `dismissed_until_unix` to `MarmotAccountRelayWarning`, inline `has_active_highest_severity` / `active_highest_severity` to `MarmotAccountRelayHealth`, `MARMOT_STATUS_RELAY_WARNING_NOT_DISMISSIBLE` (141) to `MarmotStatus`, three variants to `MarmotRelayRepairAction`, and six variants to `MarmotRelayWarningKind`, changing those C struct layouts (`#4637`). Regenerate `marmot.h` and use the matching library.

### Added

- Exported `marmot_dismiss_relay_warning` (taking `kind` and `affected_relays_fingerprint`, returning `MARMOT_STATUS_RELAY_WARNING_NOT_DISMISSIBLE` for `Critical` warnings) and `marmot_clear_dismissed_relay_warnings` returning owned `MarmotAccountRelayHealth` results freed with `marmot_account_relay_health_free` (`#4637`).
