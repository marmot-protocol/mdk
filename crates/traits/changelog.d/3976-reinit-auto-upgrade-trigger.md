### Breaking changes

- `cgka_traits::maintenance`: added serde-defaulted `reinit_auto_upgrade: Option<ReInitAutoUpgrade>` to `GroupMaintenanceState`, plus `ReInitAutoUpgrade`, `ReInitAutoUpgradeStep`, and `ReInitAutoUpgradeRequest`, the durable countdown of an automatic `ReInit` upgrade; downstream struct literals must set the field (`Part of #3976`).
