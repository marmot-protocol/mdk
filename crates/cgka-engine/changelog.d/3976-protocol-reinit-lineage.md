### Breaking changes

- `cgka_engine::group_authority::GroupAuthorityFacts`: added `reinitialized: bool` reflecting terminal `ReInit` state (`Part of #3976`).

### Added

- Recorded authenticated `cgka_group_reinit_lineage` edges in `cgka-engine` strictly upon OpenMLS-verified `ReInit` + resumption PSK + `0x8010` for non-device groups (`!0x800e`), and enforced durable `reinit_successor` anti-rollback checks across hydration, `create_group`, and `do_join_welcome` even after terminal local wipe (`Part of #3976`).
