### Breaking changes

- Account schema 235 adds `cgka_openmls_write_epoch` and triggers on protocol tables. Older MDK binaries cannot open upgraded account databases.

### Fixed

- Stop sibling app-storage SQLite writes from wiping `MlsGroupCache` and `PastPeelContextCache` on every event by tracking committed writes to `openmls_values`, `cgka_groups`, `cgka_group_snapshots`, and `cgka_group_state_checkpoints` via `cgka_openmls_write_epoch` instead of invalidating on database-wide `PRAGMA data_version`.
- Scope multi-`#h` quiet-sweep batch saturation cooldowns to the busy route units that contributed events to a saturated reply so quiet groups on the same relay keep batching, while retaining relay-wide suppression for relay-level non-rate-limit `CLOSED` rejections.
- Allow NIP-77 debt comparison (`compare::plan_debt`) when a debt window starts before `inventory.since` as long as local inventory holds events in the owed ranges, avoiding full raw sweeps over already-seen history.
- Persist bounded post-restart deferred-peel lifecycle normalization slices inside one SQLite transaction instead of separate autocommit writes per deferred row.
