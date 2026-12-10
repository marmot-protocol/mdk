### Breaking changes

- `marmot_app::MarmotAppConfig`: added `reinit_auto_upgrade_tiers: ReInitAutoUpgradeTiers` (re-exported from `marmot-session`), which selects the chats a device upgrades on its own: 1:1 direct messages on, multi-member groups off by default. Struct literals must set it; `with_reinit_auto_upgrade_tiers` sets it on a built config (`Part of #3976`).

### Added

- **Automatic post-quantum upgrade in the app runtime (`marmot-app`)**: devices configured for a post-quantum ciphersuite (the `supported_ciphersuites` gate, #3973) now move their direct messages to it automatically through a staged `ReInit`; multi-member groups follow once a host turns their tier on. The upgrade's `kind 462` requests and `kind 463` offers never appear as messages, chat-list previews, unread counts or notifications, and apps cannot send them as custom kinds (`Part of #3976`).
- `marmot_session::reinit_upgrade_target`, and the `KIND_REINIT_KEY_PACKAGE_REQUEST` and `KIND_REINIT_KEY_PACKAGE_OFFER` re-exports (`Part of #3976`).

### Changed

- **`marmot-app`**: a device advertises the `ReInit` app component (`0x8010`) only while it is configured for a ciphersuite a `ReInit` may upgrade to; a default `0x0001` device no longer advertises it (`Part of #3976`).

### Fixed

- **`marmot-app`**: the device that completes a `ReInit`'s Phase 2 now shows the successor chat, and receives its traffic, without reopening (`Part of #3976`).
- **`marmot-session`**: an automatic upgrade's `ReInit` Commit that its publish rolled back keeps the group's countdown instead of dropping it, and a countdown that comes due while its group is held for an epoch gap no longer wakes maintenance every 15 seconds until the hold ends (`Part of #3976`).
