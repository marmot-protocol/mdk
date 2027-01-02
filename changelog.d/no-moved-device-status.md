### Breaking changes

- `cgka-traits`, `cgka-engine` and `marmot-session`: removed `SendIntent::MarkDeviceGroupMoved`. The device roster component forbids setting a device's status to `Moved`, so nothing replaces it, and every other send that would set it is refused. `DeviceStatusV1::Moved` still decodes, for rosters an older version wrote.
