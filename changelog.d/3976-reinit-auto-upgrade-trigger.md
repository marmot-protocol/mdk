### Breaking changes

- `cgka_traits::maintenance`: added serde-defaulted `reinit_auto_upgrade: Option<ReInitAutoUpgrade>` to `GroupMaintenanceState` (a non-`#[non_exhaustive]` struct), plus `ReInitAutoUpgrade`, `ReInitAutoUpgradeStep`, and `ReInitAutoUpgradeRequest`; downstream struct literals must set the field (`Part of #3976`).
- `marmot_session::MaintenanceTiming`: added `reinit_auto_upgrade_delay_max: Duration` (15 minutes by default, zero in `MaintenanceTiming::immediate()`); struct literals must set it (`Part of #3976`).

### Added

- **Automatic `ReInit` ciphersuite upgrade (`marmot-session`)**: an admin device upgrades an eligible non-device group to the strongest ciphersuite it is configured for once every leaf advertises it. After a random delay it sends a `kind 462` request; after a fresh delay, once every other leaf holds a valid `kind 463` offer, it commits the `ReInit`; once that settles, the primary creator completes Phase 2 and publishes the `G_new` Welcomes. The countdown is stored in the group's maintenance record, so it survives restart. It is cancelled or restarted when membership, capabilities, or offers change. Members answer a `kind 462` on their own. Off by default: `AccountDeviceRuntime::set_reinit_auto_upgrade_tiers` turns on 1:1 direct messages and multi-member groups separately (`ReInitAutoUpgradeTiers`). A device configured only for `0x0001` (the #3973 gate) never upgrades (`Part of #3976`).
- `cgka_engine::Engine::reinit_phase2_owed_group_ids` lists the settled `ReInit` predecessors whose Phase 2 this device still owes as primary creator (`Part of #3976`).
