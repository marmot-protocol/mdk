### Breaking changes

- Added account-database schema migration `0248_group_reinit_lineage`, creating `cgka_group_reinit_lineage`, backfilling existing non-device `ReInit` pairs with durable verified completion evidence (`created_locally` creator admission or matching `accepted_reinit_welcomes` digest + `resumption_psk_erased`) and verified successor OpenMLS `GroupContext` ciphersuites, and implementing `GroupStorage`'s authenticated `ReInit` lineage methods. Older binaries refuse schema version 248; schema downgrade is not supported (`Part of #3976`).

### Added

- Enforced non-device, acyclic `cgka_group_reinit_lineage` persistence with group-write generation tracking (`cross/group_writes.rs`), durable retention across terminal `delete_local_group_data` and successor forgets, and cleanup only when explicitly forgetting the predecessor (`cross/wipe.rs`) (`Part of #3976`).
