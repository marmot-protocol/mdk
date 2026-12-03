### Added

- `key_package_member_id` names the account a transported KeyPackage belongs to: the recipient of the Welcome that adds it.

### Changed

- A group creation awaits nothing between writing its MLS state and making it canonical: the Welcome size check it runs is synchronous (mdk#3499).
