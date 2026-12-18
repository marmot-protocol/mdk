### Breaking changes

- Added account-database schema migration `0248_group_reinit_lineage`, creating `cgka_group_reinit_lineage` and backfilling existing non-device `ReInit` pairs with durable verified-completion evidence and verified successor ciphersuites. Older binaries refuse schema version 248; schema downgrade is not supported (`Part of #3976`).
- Added required `GroupStorage` protocol-lineage methods (`record_group_reinit_lineage`, `reinit_successor`, `list_group_reinit_lineage`), `GroupReInitLineageEdge`, and `GroupAuthorityFacts.reinitialized` (`Part of #3976`).

### Added

- Persisted authenticated non-device `predecessor_group_id -> successor_group_id` `ReInit` lineage edges in `storage-sqlite` and `cgka-engine` upon OpenMLS-verified `ReInit` + resumption PSK + `0x8010` validation, retaining edges across terminal local wipe and successor forget as a durable anti-rollback guard against stale Welcomes (`Part of #3976`).
