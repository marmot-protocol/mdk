### Breaking changes

- `AccountSetupRequest` and `OnboardingOptions` have a new `selected_relays_only` field, and `MarmotAppRuntime::nip46_login` takes it as a new last argument (#4671). `false` keeps the previous behavior.

### Added

- `selected_relays_only` keeps an account's setup, later relay-list and profile edits, and relay repair off the deployment's public indexers. It is saved with the account, and only `MarmotApp::set_account_selected_relays_only` lifts it. Publishing or rotating a restricted account's KeyPackage while its relay lists are not known locally fails with `MissingRelayLists` instead of asking, or publishing, the app's relays. `MarmotApp::account_setup_destinations` previews the relays setup may contact (#4671).
