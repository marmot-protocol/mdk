### Breaking changes

- **Backups taken after a `ReInit` need this version to restore (`marmot-app`)**: a backup whose chats include a group a `ReInit` replaced writes a version 2 index that older versions refuse to restore. Backups without `ReInit` keep the version 1 format (`Part of #3976`).

### Changed

- **Backups and history follow `ReInit` continuity (`marmot-app`, `storage-sqlite`)**: An encrypted backup taken after a `ReInit` records which backed-up chat replaced which, and a history bundle sent to a newly added device for a replaced group names the chat that replaced it. Restoring that backup, or importing that history, shows the replaced group's messages in the same conversation as the current one. Backups and history bundles without `ReInit` keep their old format, and older backups still restore as before. A lineage that is broken, cyclic, contradicts the joined group's authenticated `ReInit` origin, or conflicts with a link the device already holds is refused without writing anything (`Part of #3976`).
