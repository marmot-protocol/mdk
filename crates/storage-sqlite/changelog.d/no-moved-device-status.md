### Breaking changes

- Account schema migration `0281_drop_unsent_moved_status` bumps the account schema version from 280 to 281; older builds supporting only schema versions through 280 refuse to open the upgraded database. It deletes an unsent `MarkDeviceGroupMoved` change that an older version left, and that change's frozen Commit.
