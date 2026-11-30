### Changed

- An admin's device now turns on account-devices (`marmot.group.account-devices.v1`) by itself in each group that can
  take it, once every member device advertises it, after a random delay of up to 15 minutes, while device groups are on
  (`MarmotAppConfig::with_device_groups`, on by default). Admins no longer have to tap "turn on" for each group;
  `enable_account_devices` (MarmotKit and C `marmot_enable_account_devices`) still turns it on at once. It follows the
  spec change in marmot#528.
