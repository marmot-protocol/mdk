### Breaking changes

- `marmot_create_identity`, `marmot_create_identity_with_profile`, `marmot_create_identity_with_initial_profile`, `marmot_login`, `marmot_login_recovering_incomplete_setup` and `marmot_nip46_login` take a new `uint8_t selected_relays_only` before `out` (#4671). Pass `0` to keep the previous behavior, or `1` to keep the account off public indexers. Regenerate `marmot.h` and pair matching headers and libraries.

### Added

- Added `MARMOT_ONBOARDING_SELECTED_RELAYS_ONLY` (`4`), `marmot_account_selected_relays_only`, `marmot_set_account_selected_relays_only`, `marmot_account_setup_destinations` with `MarmotAccountSetupDestination` and `MarmotAccountSetupDestinationList`, and `marmot_account_setup_destination_list_free` (#4671).
