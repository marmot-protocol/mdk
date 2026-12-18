### Breaking changes

- Added `lineage_hop_index: u32` (`#[serde(default)]`) to `TimelineMessageRecord` so `canonical_order_key()` preserves hop-shifted chronology across stamped lineage heads (`Part of #3976`).

### Added

- Extended `app::timeline` (queries, `opening`, `capture`, `edits`, `presentation`, `removal_validation`, `reports`, `threads`, poll tallies/vote pages, and prune/rebuild helpers), `app::caches`, `cross::reinit_lineage` (`reproject_stitched_chain_if_needed_tx`), and `app::account_projection` (`GROUP_STANDING_COLUMNS`, hidden stub handling, visible `app_messages`) across stitched multi-hop `ReInit` lineage chains (`Part of #3976`).
